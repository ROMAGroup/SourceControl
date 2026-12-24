# Audit: the sandbox for commands `sc` starts (T233 to T237)

Date: 2026-12-23. Scope: `boxed.rs`, `Client::tunnel` in `net.rs`,
`Outside::tunnel` in `access.rs`, and the changes to `jobs.rs`, `agent.rs`,
`agent/confine.rs`, `env.rs`, `mcp.rs`, `cli_agent.rs` and `cli_env.rs` that
use them. Auditor: the agent that built it. Its red team is a separate
session, before it merges.

## Checklist
| Item | Answer |
|------|--------|
| Only libraries in crypto.md do cryptography | yes; none added. The proxy passes TLS on unread |
| No new crate | none. A new program is used where it is installed: `bwrap` (bubblewrap 0.8 or newer; an older one works, and then a command could make a sandbox inside this one) |
| All network requests go through `Outside` and `net::Client` | yes: `tunnel` has the checks of `fetch` (https, public addresses, the address that was checked is the one used) and is on record before it connects |
| Keys never logged or in errors | nothing new is written but `limits.json`: paths, hosts, names of variables |
| Size cap before every untrusted read | yes: 16 KiB for what a command asks of the proxy; what it then sends and gets is not kept |
| No `unwrap`/`expect` on untrusted input | yes; two on a lock that nothing can poison |
| Fails closed | yes: no `bwrap`, no limits file, one that does not parse or a copy that is not the run's: the command is not started |
| Every T-id marked mitigated has a passing test | yes; they need a working `bwrap`, which CI's Linux job insists on |

## Findings from the build
| Severity | Finding |
|----------|---------|
| high | As root, a command in bubblewrap could change the kernel's settings: it owns the files in `/proc/sys`, and bubblewrap closes that folder only to others. `core_pattern` names a program the kernel starts outside every sandbox. Fixed: they are laid over read only |
| high | A project's `LD_PRELOAD` would have been loaded by bubblewrap itself, before it holds anything. Fixed: it starts with an empty environment, and the command's comes in over its input |
| high | A variable an agent set on this computer went into the person's next build. Fixed: it waits for the person (T236) |
| medium | An agent could set `inherit all`, so that later runs get the person's credentials. Fixed: a person's to widen |
| medium | From the review: the computer's own secrets (`/etc/shadow`, SSH host keys, cloud setup) could be read where `sc` runs as root or in their group. Fixed: closed, with a list for the owner (T237) |
| low | A run's caches stayed on the disk after it. Fixed: they go with the run |

## What is left
- The kernel is shared, and its keyring is not hidden. No filter on system
  calls: that needs `unsafe` or a new crate, a decision of its own.
- An open host can be sent anything, and the name in the TLS greeting is not
  compared with the one that was asked for: a large host that serves many
  sites could pass a connection on to another of its own.
- Folders outside the usual places (`/data`, `/opt`) can be read until the
  owner lists them.
- A file that is closed by itself, such as `/etc/shadow`, is covered where it
  is. When the system replaces it while a command runs, the cover goes with
  the old one, and a command that runs as root could read the new one.
- Not tried: a distribution other than Ubuntu 24.04, WSL, a system where
  `/home` is a link, bubblewrap before 0.9.
