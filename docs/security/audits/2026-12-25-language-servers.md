# Language servers

2026-12-25. Covers `sc language` and the editor's use of it: `language.rs`,
`language/`, `cli_language.rs`, the additions to `boxed.rs`, `agent.rs`,
`agent/confine.rs`, `env.rs` and `mcp.rs`, and `app/lib/language_*.dart`.
Threats T440 to T449; how it works: [language.md](../../language.md). Written by
the session that built it. The red team by another one is a file of its own.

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
| Only the libraries of crypto.md, keys, nonces, sealed objects | n/a: none is used. A random mark for the guard comes from `getrandom`, as for commands |
| Every read of untrusted input has a cap before it takes room | Yes. A server's header 8 KB and message 16 MB (`wire.rs`), 8 waiting; requests to `serve` 16 MB; a file outside the project 4 MB; settings files of the project 1 MB, and only plain files. That last one was missing until this audit: a `rust-toolchain` that leads to `/dev/zero` was read without end (`t444_a_settings_file_is_a_small_file`) |
| No `unwrap` or `expect` on untrusted input | Yes: those left are on the program's own pipes and maps |
| Secrets | A server gets no secret of the project's and no variable that looks like one; what it says is searched for them (T447) |
| Nothing private in a public view | The app's state dump and log hold no words of a server (T449) |
| New dependencies | None, in Rust or Dart |
| Each threat marked mitigated has a test | Yes, named in its row |

## What was found on the way
Two reviews by agents that had not written it, before this file:

| Found | Now |
|---|---|
| High: a server in the sandbox could write in the folder from which the next sandbox is put together, and so open any folder to itself by a link | It writes in one folder of its own there; a link is refused as well (`t441_a_sandbox_is_not_made_of_what_its_server_left`) |
| A server could name any text file of the person's as "the definition", to have them open it | From the sandbox only what it can see there; without one it still can, which T445 says |
| 64 messages of 32 MB could wait | 8 of 16 MB |

## Not covered
- Real Windows was not tried: the tests ran there under Wine, and CI runs them
  after the push. There is no sandbox on Windows, and the question says so.
- What a server's own version does with a project's files is its makers'. The
  tests of T442 and T443 check what `sc` sets; six real servers were tried by
  hand with planted programs, and none ran.
- macOS.
