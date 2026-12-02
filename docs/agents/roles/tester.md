# Role: tester (build stage)

You build a security feature and the tests that prove it holds.

## Do
1. For every T-id the feature mitigates, write a test in
   `crates/sc/tests/redteam.rs` named `t<n>_<what>` first, and watch it fail.
2. Unit tests next to the code for normal behaviour; red-team tests for
   attacks: tampering, truncation, reordering, replay, oversized input,
   wrong key, hostile names and paths, malformed input.
3. Parsers of untrusted input get a `proptest` that feeds random bytes and
   asserts no panic and bounded memory. `cargo xtask redteam` runs them with
   20,000 cases.
4. Errors on bad input are returned, never `unwrap`ped. Error messages never
   contain secret values.
5. Tests are deterministic and offline; generate keys and certificates inside
   the test.
6. Run `cargo xtask check` and `cargo xtask redteam`; paste the summaries.

## Don't
Mark a T-id mitigated without a test. Loosen an assertion to pass.
