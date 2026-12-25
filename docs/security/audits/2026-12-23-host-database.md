# Audit: the host's database and backups (2026-12-23)

By the session that wrote it, so this is not the red team; that is still to
do by another session ([workflow](../../agents/workflow.md)).

**Scope:** `crates/sc-host`: `dir`, `db`, `schema`, `backup`, the `db` commands.

**New dependencies:** `rusqlite` 0.44 with SQLite built in (MIT; the database),
`fs4` 1.1 (MIT or Apache-2.0; free disk space, which the standard library
cannot tell without unsafe code). `cargo xtask audit`'s result is in the pull
request.

| Question | Answer |
|----------|--------|
| Can a value reach SQL text? | No. Every value is bound. Text built with `format!` holds our own constants, and in `backup::sum_up` table names read from our own schema, quoted. |
| Can anything secret be logged? | Operations have fixed names; errors hold no values. SQLite's own message for a broken rule names the table and column only. |
| What can grow without end? | Queue, log, kept answers, slow list and backups have limits. The database has a largest size. |
| What if a check cannot be done? | It counts as failed, except the list of mounts on Linux: if `/proc` cannot be read, a network drive is not noticed. |
| Unsafe code? | Forbidden in the crate; `xtask audit` checks it. SQLite itself is C. |

**Each protection was switched off once** and a test failed, except three:
`query_only` on readers (the file is also opened read-only), the pause for
new reads (the log also stayed small without it on a fast disk; without
emptying it at all the test fails) and the race between a caller giving up and
its write starting (a few instructions wide; decided by one atomic step).
