# Audit: keys and vaults in the app (T440 to T446, T387)

Date: 2026-12-25. Scope: `own.rs`, `cli_own.rs`, the new commands and options in
`cli_private.rs`, what they needed in `config.rs`, `vault.rs`, `ring.rs` and
`remote.rs`, `crates/sc-rights`, and `private_*.dart` in the app. Auditor: the agent that built it.
Its red team is a separate session, before it merges. Why it is built this way:
[research/keys-in-the-app.md](../research/keys-in-the-app.md).

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes; none added, and no new format: keys, slots, copies and rings are made by `vault.rs` and `ring.rs` as before |
| No new crate or Dart package | none from outside. `crates/sc-rights` is ours and new; it uses `windows-sys`, Microsoft's bindings, which were in the tree. The ready-made crates for this are old, or used by hardly anybody |
| `unsafe` code | only in `crates/sc-rights/src/windows.rs`, seven system calls and what frees their memory, each with why it is safe. It gives and takes text; what the text means is judged in safe code, tested on every system. `sc` and `sc-host` forbid it as before |
| All network requests go through `Outside`, `net::Client` or `host::Client` | yes; the app asks nothing itself. `status --fetch` reads the host's branch of private files as a pull does |
| Keys never logged, printed or in errors | yes; a test runs the commands, also where they fail, and looks for every key it made. The app has no box for one |
| Size cap before every untrusted read | yes: a key file is read up to the cap of `config.rs`; what the host sends goes through `ring.rs` |
| No `unwrap`/`expect` on untrusted input | yes |
| Fails closed | yes: a recovery key or copy that does not open the vault is an error, and `share`, `remove` and `accept` change nothing when the list is another one than was looked at |
| Every T-id marked mitigated has a passing test | yes |
| Nothing is deleted | only what the same step made and never used: a key or vault that could not be finished |

## Findings from the build
| Severity | Finding |
|----------|---------|
| high | `sc vault get` wrote out what `sc` keeps in the vault for itself, a person's key among it. Fixed as a change of its own (T387); a test also looks whether a variable, a secret, a command or an agent's run gets such an entry by its name: it does not |
| medium | Between the look at who would come or go and the step itself the list can change, and the step would then be about another key. Closed: `--instead-of` is checked inside the change, on the newest list, at each try |
| medium | `sc vault recover` cannot help with the vault in `~/.sc`: without its key that vault was not found. Fixed: `sc private recover` |
| high | From the review of the change: on Windows nothing looked at who can read a key file, and a new one took the rights of its folder. Documented since 2026-12-02 (RT-31), and harmless in a person's own folder. Fixed (T446) |
| low | From the review of the change: a link in the place of a key file was followed, on every system, when the key was read or closed to others. Fixed (T446). New since: a key named through a link, or by the shell's `<(...)`, is refused, and the message says what to do |
| medium | From the review of the design: a secret key with line breaks, spaces or a label in it got past the first check of the app's boxes. Fixed: the text is tidied first |
| low | A secret key after a word that ends in `a` to `f` was not noticed in a box; and a person's own key, typed by hand, was taken for a secret one near its end. Both found while using the app. Fixed |
| low | A recovery key on a disk without permissions, as most USB sticks are, was refused when it was needed. Fixed: it is read, and `sc` says that others may have read it |

## What is left
- A program that runs as the person and does not say that it is an agent can
  press the buttons, run the commands and read the key's file (T56).
- The app's memory, and what a screen recorder or another program sees of the
  boxes before a pasted key is gone from them, are the system's to protect.
- A step cut off by a crash leaves its files until the next step on the vault.
  `sc private status` says so.
- On Windows, an everyday key on a network share whose server has other numbers
  for people is refused, since `sc` cannot tell that the owner is the same
  person. `SC_VAULT_KEY` works there.
- "On the same disk" goes by drive letter on Windows, so two partitions of one
  disk count as two.
- Whether a copy or recovery key is still where it was put, nobody checks. `sc
  private recovery --check` does, when it is asked.
- Not tested: a real USB stick, and macOS (paused).
