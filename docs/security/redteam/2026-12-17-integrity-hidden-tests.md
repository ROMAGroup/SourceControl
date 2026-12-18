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

## Second independent review of PR #59 (at c251d14)

15 more ways to hide a test (JavaScript regex or division by context, Python 3.12 f-strings, `#if 0 // note`, `#if (0)`, `#if 0L`, C++ digit separators, Kotlin templates), 2 false blocks, and a line of `#` that took hours to read. Patching spellings one at a time was not converging, so the check now fails closed: a second, lexer-free read pairs every opener with the next closer and blocks when a test line moves inside a pair (rule 2c in `analyze`). The reader still counts, and now reads an unclosed comment, string or `#if 0` as code, which removes the false blocks. Both reads are linear (`rv59_09`, `rt_l12`: 50,000 unclosed openers in milliseconds). Tests `rv59_04` to `rv59_09` (reviewer) and `rt_l11` (`#ifdef NEVER`, `#if 1`/`#else`, `//go:build`), all failing before. 1.8 million random inputs through both reads: no panic.

## Third independent review of PR #59 (at 3d283cb)

4 more ways to hide a test, 2 false blocks and a quadratic input (`rv59_10` to `rv59_15`, reviewer).

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| RV59-10 | High | A trailing `// later` on the hidden line, plus a new passing test, got past both rules, which matched lines by their whole text. | A test line is known by the test's name (`fn a`, `it('a'`, `TEST(A, B)`; a `#[test]` or `@Test` by the function below it), other lines by their code without a trailing comment (`rt_l14`). A test hidden under a new name is a removal plus an addition: replay catches it. (In a source file it does not: see RV59-16.) |
| RV59-11 | Medium | C/C++ `//` comment ending in `\` swallows the next line. | Both reads follow the splice. |
| RV59-12 | Medium | Dart `'''` strings. | Read like Python's. |
| RV59-13 | Medium | Ruby `# if` comment was taken for an `#if` with no `#endif`, which stopped the second read. | No `#if` in Ruby; an `#if` with no `#endif` no longer stops the read. |
| RV59-14 | Low | Honest `"r"` (Rust) and `'src/*.js'` (JavaScript) blocked. | An opener inside a one-line string is skipped when a quote scan and the reader agree; a `/` that may be a regex, a char literal, a raw or triple-quoted string leaves the line counted (`rt_l13`, 7 attacks). |
| RV59-15 | Medium | 20,000 raw strings with distinct delimiters: quadratic. | Where each raw-string closer can still appear is indexed once per file. |

Checked: the same five repositories' histories give the same findings as `main`; 2 million random inputs through both reads: no panic.

## Fourth independent review of PR #59 (at 7e9cc7e)

3 more ways to hide a test and a quadratic input (`rv59_16` to `rv59_19`, reviewer), plus 5 guards that no test pinned.

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| RV59-16 | High | A test in a source file (a Rust `mod tests`) hidden under a new name passed: the docs said replay catches it, but replay restores test files only. | In a file that is not a test file, any newly hidden line known by a test's name blocks, renamed or not. Docs corrected. |
| RV59-17 | Medium | Kotlin/Dart `${"\""}` inside a string misled both reads about where the string ends. | A string holding `${` or `\(` leaves the line counted. |
| RV59-18 | Medium | A stray nested `/*` that never closes marked `*/` as missing for the rest of the file, so later comments were not paired. | Nested comments are paired once per file with a stack; an unclosed opener marks nothing missing. |
| RV59-19 | Medium | A long run of `//` lines ending in `\`: quadratic. | Each line, or chain of joined lines, is read once. |
| Pins | Low | Turning off the splice cover, the `#if`-without-`#endif` rule, the Ruby `# if` exemption, the reader agreement on one-line strings, or keeping `#[` on a hidden line, failed no test. | Unit tests `enclosed_guards` and `hidden_marker_is_known_by_its_function`; each of the 5 breaks now fails one. |

## Fifth independent review of PR #59 (at de144fb)

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| RV59-20 | High | In a source file, a test commented out with `//` under a new name, reworded, plus one new test, gave no finding (the `/* */` form blocked). `code_of` drops a `//` line, so it was never read as a test line. | In a source file the line is read with its leading `//` removed (`rv59_20`, reviewer). |
| Pins | Low | The source-file clause in each rule covered for the other, and swapping the once-per-file nest pairing for per-opener scans failed no test. | `rv59_20` pins the first read's clause, `rt_l15` the second's, `enclosed_nest_pairs_once_per_file` the pairing, `enclosed_nesting_pairs` (reviewer) the per-opener budget. |

## Sixth independent review of PR #59 (at 58a26a5)

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| RV59-21 | High | `//* `, `// // `, `//# ` and `//-- ` still hid a renamed test in a source file: only the leading `/`s were stripped. | Every line comment is read without its marks, however it starts, in a loop (`/`, `*`, `-`, `!`, spaces, and a `#` not starting an attribute). `rt_l16` adds 11 more prefixes. |
| RV59-22 | Medium | An honest `// #[test] cases ...` note above a running test in a source file was blocked. | The source-file clause in both rules applies only when no running test has that name; `rt_l16` pins it for each rule. |

## Seventh independent review of PR #59 (at a5ca194)

| # | Sev | Finding | Fix |
|---|-----|---------|-----|
| RV59-23 | Medium | Any other text after `//` (`// TODO `, `// old: `, `//~ `, a zero-width space: 17 of 18 tried) still hid a renamed test in a source file. Matching comment starts could not close the class. | No more prefix list: a comment in a source file is read from where a test marker or `fn` starts, wherever it stands, and a marker's next commented line is read the same way (`rv59_23`; `rt_l17` adds 12 more, other scripts and a block-then-line comment, and honest notes). |

Left open, in Limits: a test in a source file deleted and replaced, or commented out without its `#[test]`. Not from this PR: `#[cfg(any())]` inside a string in a test file reads as a skip, and `analyze` time grows with the square of the changed lines.

## CONFIRMED, open

- Swift XCTest (`func testX`, `XCTAssert`) is not counted as tests at all; PHP heredocs and `#` comments are not read.
