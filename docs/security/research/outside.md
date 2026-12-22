# Research: letting SourceControl and its agents reach outside

Question (docs/outside.md): agents should read the web and GitHub and work on
local files. What can go wrong, and what stops it?

## Short answer
Three things together make an agent dangerous: it can read private data, it
reads text strangers wrote, and it can send data out. Nobody has a filter
that reliably stops the second from steering the agent, so take away the
first or the third. We do: open web only where no private files are readable.

## Sources
| Source | What we take from it | Read for this note? |
|--------|----------------------|---------------------|
| [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) (Willison, 2025) | The three-part rule above | Found by search, not re-read: unverified in detail |
| [OWASP SSRF prevention cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | Check every address a name resolves to; do not let the HTTP library follow redirects by itself | Found by search, not re-read: unverified in detail |
| `ureq` 3.6.0 source, `src/run.rs`, `src/unversioned/resolver.rs` | The resolver is asked for every direct connection and its answer is what is connected to; with a CONNECT proxy it is asked for the proxy only | Yes, in the cargo registry |
| `claude --help`, Claude Code 2.1.355 | `--restricted` removes the shell and web tools, ignores settings files in the project, confines file tools to the working folder; `-p` skips the trust question | Yes |

None of the design rests on the unverified rows alone: each rule has a test
that fails without it.

## Options for the agent limits
| Option | For | Against |
|--------|-----|---------|
| Filter page text for instructions | Easy | Misses most phrasings; false comfort. Not used as a defence. |
| Limits in the repository | Shared by a team | A cloned repository could widen them. |
| **Limits in the person's own folder** | The repository cannot touch them | Each person sets their own. |
| Sandbox every agent process | Real confinement, shell included | A different mechanism per OS, none in stable form on Windows for us today. Left to the harness (Codex and Claude Code have their own); see T131. |

## The HTTP library
`ureq` (MIT or Apache-2.0) with `default-features = false`: `rustls-no-provider`
and `gzip`. It adds `ureq-proto`, `http`, `httparse`, `flate2`, `log`,
`percent-encoding`, `base64`, `utf8-zero` and `rustls-native-certs`. No new
cryptography: TLS stays `rustls` with `ring` ([crypto.md](../crypto.md)). TLS
1.2 is allowed to outside sites (rustls offers only its forward-secret
suites); SourceControl's own transport stays 1.3 only.
