# Debugging

2026-12-25. Covers `sc debug`, the agents' tool `debug` and the app's
debugger: `debug.rs`, `debug/`, `cli_debug.rs`, `speaker.rs` (which language
servers now use as well), the additions to `boxed.rs`, `env.rs`, `jobs.rs` and
`mcp.rs`, and `app/lib/debug_*.dart`. Threats T460 to T468; how it works:
[debug.md](../../debug.md). Written by the session that built it. The red team
by another one is a file of its own.

```
---- summary (audit) ----
PASS     advisories
PASS     licences and bans
PASS     secret scan of this repo
PASS     no details of real machines
PASS     unsafe code forbidden
```

| Question | |
|---|---|
| Only the libraries of crypto.md, keys, nonces, sealed objects | n/a: none is used. Random marks and the name of the relay's socket come from `getrandom` |
| Every read of untrusted input has a cap before it takes room | Yes: a header of 8 KB and a message of 64 MB, 2 waiting. That is more than for language servers, because CodeLLDB sends every element of a long list at once. Build logs are read in pieces of 64 KB |
| No `unwrap` or `expect` on untrusted input | Yes: those left are on the program's own pipes and maps. 20,000 random orders of messages and requests are part of `cargo xtask fuzz` (`t466_any_message_at_any_time`) |
| Secrets | The program gets those of the project, as with `sc exec`; the debugger does not get them among its own variables. All that comes back is searched for them (T465) |
| Nothing private in a public view | The app's state dump and log hold no names, values, output or commands (T465) |
| New dependencies | `socket2`, for Unix sockets on Windows, which the standard library lacks. It was in the tree already, by way of `tokio` |
| Each threat marked mitigated has a test | Yes, named in its row |

## What was looked at by hand
Six real debuggers on Linux (lldb-dap 18, CodeLLDB, gdb 15, Delve, debugpy,
Dart's), from the command line and as an agent in its sandbox: lines with and
without a condition, stepping, pausing, a panic or an uncaught error, values,
output, the end.

## Not covered
- Real Windows was not tried: the tests ran there under Wine, but not the two
  of the relay, because Wine has no Unix sockets. CI runs all of them, and
  starts CodeLLDB and debugpy for real there (`real_a_rust_program`,
  `real_a_python_program`). No other debugger was tried on Windows.
- An agent without a sandbox (`--whole-computer`) debugs as it runs commands:
  with all that its person can reach.
- A `.venv` in the project holds the interpreter that Python's debugger runs
  with. It is the one the program would run with.
- macOS.
