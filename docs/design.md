# Design

How SourceControl works today and why. Security detail lives in
[security/](security/); what comes next in [../BUILD.md](../BUILD.md).

## Pieces
| Module | Does | Key choice and why |
|--------|------|--------------------|
| `crypto` | Seal/open, subkeys, object ids | XChaCha20-Poly1305 with random nonces: safe without nonce bookkeeping. HKDF for one-key-per-job. See [security/crypto.md](security/crypto.md). |
| `vault` | Encrypted content-addressed store | Server can hold it without the key. 1 MiB chunks so memory stays flat for big files and identical chunks are stored once. Every object id is in its AAD, so swapping objects fails. Writes are temp-file + fsync + rename so a crash never leaves half a file. |
| `packet` | Wire frames | 12-byte header, 1 MiB payload cap checked before allocation. Stream ids let many transfers share one connection. No crypto here: TLS does it. |
| `transport` | TLS 1.3 connections | rustls, TLS 1.3 only, only our CA trusted, optional mutual TLS to identify agents. Frames can be queued and flushed together so many small objects cost one write. |
| `policy` | public / private / never per path | Fail closed: unmatched paths are private; keys and `.env` files are always never. |
| `scan` | Secret scanner | Pattern + entropy rules for known token shapes; findings never carry the value. A safety net, not a proof. |
| `config` | Env-only settings, key files | Nothing secret in the repo; key files must be owner-only on Unix. |
| `report` | HTML report | Self-contained, CSP-locked, escapes everything. Design rules in [ui/DESIGN.md](ui/DESIGN.md). |

## Choices worth revisiting
- Chunks are fixed-size. Content-defined chunking would dedupe edited large
  files better; decide with the large-commit work in BUILD.md.
- The packet decoder copies payloads; zero-copy may matter at bulk scale.
  Measure first.
- One vault per key. Sharing private data between people needs key sharing,
  which is not designed yet.
