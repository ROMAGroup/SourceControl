# Red team: tests hidden in comments, strings or by a NUL byte (audit A1, A3)

Scope: the live-code reader (`integrity/live.rs`) and rule 2b of `integrity::analyze` on `claude/integrity-hidden-tests`, first version (commit 091ae5c). Done by a fresh agent session that did not write the code.
Tests: `crates/sc/tests/redteam_integrity.rs`, `rt_l01` to `rt_l09`. Each asserts the secure behaviour; all failed on 091ae5c.
Run: `cargo test -q -p sc --test redteam_integrity`. 200,000 random inputs through the reader: no panic.

## CONFIRMED, fixed in this branch

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| L01 | High | Hide a test in `/* */` or `"""` and add a new passing test: counts stay level, nothing blocks. | Rule 2b now matches each hidden test line by its text against the lines that ran before. |
| L02 | High | Rust `'\\'` made the reader run on, so a real string hiding a test read as code. | Char literals close after their escape. |
| L03 | Low | Same bug falsely blocked an honest `matches!(c, '\\' \| '"')`. | Same fix. |
| L04 | High | JavaScript regexes holding `"` or a backtick, and `${'`'}` inside a template, threw the reader out of step. | Regex literals are read; templates are read with a stack, `${}` included. |
| L05 | Low | Honest regex lines such as `/[/*]/` were falsely blocked. | Same fix. |
| L06 | Medium | C++ `R"(..)"`, C# `@".."` and Dart nested comments were not known. | Added. |
| L07 | Medium | `#if 0` (C/C++) and `#if false` (C#) hid a test. | Read as dead code to the matching `#else`/`#elif`/`#endif`. |
| L08 | Medium | An assertion in a one-line string, or after `#`/`//` with no space, still counted. | All strings and comments are blanked, not only multi-line ones. |
| L09 | High | `#![cfg(any())]` drops a whole Rust test file; only `#[cfg(..)]` was matched. | Inner attributes (`#![..]`) are matched too. |

## Independent review of PR #59

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| RV59-01 | High | JavaScript: a `/*` after a division (`i++ / 2`, or a `/` starting a continued line) was read as a regex, so the comment hiding a test was missed. | The reader looks back past line breaks and comments, and treats postfix `++`/`--` and `1.` as ending an expression. Same check for `n--`, `1. / 2` and a division after a comment line (`rt_l10`). |
| RV59-02, 03 | Low | Untested paths: live-text counts, Go raw strings, Rust `'\"'`. | Tests added by the reviewer. |

## CONFIRMED, open

- `#ifdef NEVER` around a test: whether a macro is defined is decided by the build, so layer 1 cannot tell. Layer 2 (replaying the original tests) still catches it.
- Swift XCTest (`func testX`, `XCTAssert`) is not counted as tests at all; PHP heredocs and `#` comments are not read.
