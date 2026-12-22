# Red team: private rules whose part can only end in a dot (#73)

Fresh agent session, 2026-12-18, on the fix for issue #73 before its PR.
Tests: `crates/sc/tests/redteam_pr73.rs`.

## Findings
| Id | Severity | Finding | Status |
|----|----------|---------|--------|
| RT73-1 | medium | `private secret[!!--/-~]/**`: a negated class that leaves only `.`, a space and control characters (ignored in a private rule) was read as an ordinary character, so the trailing-dot check missed it. It protects nothing: no stored name ends in `.` or a space. | Fixed: in a private rule a space reads like a dot. |
| RT73-2 | medium | `private secret[!!-~]/**` and `{secret[!!-~],keys}/**`: a part that can only end in a space, the same hole spelled with a space. | Fixed with RT73-1. |
| RT73-3 | low | `private SECRE~1/**`, `con/**`, `nul.txt`: parts `bad_component` never stores (Windows short and device names) are accepted and protect nothing. | Fixed 2026-12-22 (#84): a private part is refused when no name it can match is storable (`policy/stored.rs`). |
| Wording | low | `{secret.,keys}/**` is refused as "would match nothing" though `keys/**` matches. | Fixed: the message says part of the rule can never match. |

## What held
Look-alike dots (U+2024, U+FF0E) are storable and accepted; no character
case-folds or NFC-normalizes to a trailing `.`; `never` rules still name
such working-tree files; `secret[--.]`, `secret.**`, `{a.,b}c`,
`secret.?` stay accepted. A 1,000-rule fuzz of one random class after
`secret` found no other hole (weak evidence: random classes rarely take
RT73-1's shape).

## Sabotage
Removing the new check fails `private_part_that_can_only_end_in_a_dot_is_refused`.
Dropping the space from either side of the class reading fails it and
`rt73_1` or `rt73_2`.
