# Debugging

Stop a program where you want, go on step by step, and see what its variables
hold. `sc` uses the **debugger you have**, speaks to it for the app, for
agents and for scripts, and installs none.

```sh
sc debug list                       # which are here, and what it could start
sc debug run --break src/main.rs:12 cargo run -- --level 2
sc debug run --break "app.py:40 if n > 3" --show "items[0]" python app.py
sc debug run cargo test a_test      # with no place: stops where it panics
```
`run` says at every stop where it is, what called it and what the variables
hold, and goes on by itself: for one look without a question. `--entry` stops
at the program's beginning too, `--json` prints what `serve` does. In the app
you decide at each stop: [app/README.md](../app/README.md#debugging). Agents in
an `sc` run do so too, with the tool `debug`.

| Language | Debugger | Where it is looked for |
|---|---|---|
| Rust, C, C++ | lldb-dap (LLVM 18 or later) | PATH, also `lldb-dap-18` and later; on Windows also `Program Files\LLVM` |
| | CodeLLDB | PATH, or the extension in your VS Code. First on Windows |
| | gdb 14 or later | PATH |
| Go | Delve (`dlv`) | PATH |
| Python | debugpy | the packages of the project's `.venv` or `venv`, or of your Python, or the extension in your VS Code |
| Dart | Dart's own, also Flutter's | `dart` on PATH |

Of those for one language the first that is there is used. `sc settings set
debugger gdb` names one for Rust, C and C++.

## What to debug
You write the command as you would to run it, without a shell:

- `cargo run ...` and `cargo test ...` are built first, and what Cargo made is
  started. If it makes several programs, say which, as with `--bin NAME`.
- `python FILE ...`, `python -m MODULE ...`, `go run ./DIR ...`,
  `go test ./DIR ...`, `dart run FILE ...`.
- Any other program: `./build/game --level 2`. The project's `build` command,
  if `.sc-env` has one, runs before it; `--no-build` leaves that out.

A line `task debug COMMAND` in [`.sc-env`](environment.md) is offered first.

The program gets what `sc exec` gives a command: the project's variables and
your secrets for it. Its input is empty.

## Safety
Debugging runs the project's code, as running it does, so:
- **Nothing starts by itself.** Not when a project opens and not for a line
  you want to stop at: only when you press for it or write the command. `sc`
  does not join a program that runs already.
- **The project does not choose the debugger.** It is one of those above,
  from a folder of your own, never from the project. Files with which a
  project could give it commands are not read (`.lldbinit`, `.gdbinit`,
  scripts in the program), nothing is fetched for it, and the project's
  variables go to the program, not to the debugger. Python is the exception:
  the project's own interpreter runs the debugger and the program.
- **An agent's program runs in the agent's
  [sandbox](environment.md#the-sandbox)**, with its debugger. Yours runs as
  your own commands do, without one. In a run on a
  [host's runner](runs.md#what-a-run-gets) it is there when the runner's owner
  turned it on.
- **No port is opened.** Delve, which speaks only over a connection, gets a
  socket that only your account can open.
- **What the program prints is never taken for its debugger's word.** On
  Windows LLDB would mix the two, so there the program prints into two pipes
  of its own.
- What a debugger says is taken as the program's word: sizes and times have
  limits, text is cleaned, and it gets no terminal, no window and no second
  program. The project's secrets are hidden in values and output.
- `--show`, a condition and what you watch are worked out **in the program**,
  and can change it: `n = 3` does what it says.

## For an editor or a tool
`sc debug serve` takes one JSON request a line and prints one JSON answer or
event a line, until its input ends; the program ends with it. Lines count
from 1. One program at a time.

| Request (`id` and `do`, with) | Answer |
|---|---|
| `list` | `adapters`: `name`, `path`, `get`; `commands` it could start |
| `breakpoints`: `path`, `lines` (`line`, `if`) | all of that file's; before the start or during it |
| `start`: `command`, `folder`, `entry`, `build` | |
| `go`, `over`, `into`, `out`: `stop`, `thread` | |
| `pause`, `stop` | |
| `stack`: `stop`, `thread`, `from` | `frames`: `id`, `name`, `path`, `line`, `outside`; `more` |
| `scopes`: `stop`, `frame` | `scopes`: `name`, `ref`, `slow` |
| `variables`: `stop`, `ref`, `from` | `variables`: `name`, `value`, `type`, `ref` (0: no parts); `more` |
| `evaluate`: `stop`, `frame`, `text` | `value`, `type`, `ref` |
| `read`: `path` of a frame that was `outside` | `text` |

What went wrong is `error`. Events: `state` (`building`, `starting`,
`running`, `stopped` with `stop`, `reason`, `thread`, `threads` and `frames`,
or `ended` with `code` or `why`), `output` (`kind`, `text`) and `breakpoints`
(which lines the debugger found a place for). `stop` is the number of a stop:
a question about an older one is refused.

## Limits
- At most 50 frames and 200 values at a time; ask for more with `from`. A
  value is cut at 4,000 letters.
- CodeLLDB sends all of a long list at once: 100,000 elements take seconds.
  Working out a list that long with `--show` takes lldb-dap as long; opening
  it among the variables does not.
- On Windows, CodeLLDB and debugpy are tried after each merge; the others were
  not tried there yet.
- gdb takes a line that is changed while the program runs when it stops next.
- Processes that the program starts run on without the debugger.
- Dart's debugger has no stop at the beginning, so `--entry` looks for `main` in
  the file that is started and stops there. A `main` that the file
  takes from another one is not found: then the program runs.
- The app keeps the lines to stop at for each repository, on this computer. It
  knows them by their number: a file that another program changes while it is not
  open in the app may have them at other lines then. Of two windows with one
  repository, the last one's are kept.
- Not built: changing a variable by hand, stopping when a value changes,
  JavaScript and TypeScript, a program on another computer.
- macOS: not tested.
