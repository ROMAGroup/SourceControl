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
| `repo` | History: commits, branches, merge, journal | See "History" below. |
| `merge` | Three-way line merge, unified diffs | Our own longest-common-subsequence line diff, exact by construction (`similar` 2.7 misreported positions, see RT-H13); overlapping edits become conflict markers. |
| `gov` | Governance rules, signed approvals | See [governance.md](governance.md). Ed25519 from `ring`. |
| `report` | HTML report | Self-contained, CSP-locked, escapes everything. Design rules in [ui/DESIGN.md](ui/DESIGN.md). |

## History
A repository is a `.sc/` directory at the root.
- **Objects.** Public objects (blobs, trees, commits) live under
  `objects/`. Each is named by the BLAKE3 hash of `sc-<kind>\n` plus its
  bytes, and the hash and kind are checked again on every read, so a
  damaged or swapped object is an error, never wrong data.
- **Trees.** A tree lists public files only.
- **Private files.** These go into the vault: their contents as
  `sc-repo/<id>/blob/<hash>`, and a manifest of their paths as
  `sc-repo/<id>/snap/<token>`. All of them are written in one index update
  (`Vault::put_many`), so they appear together or not at all. A commit holds
  only the random `token`, so public history shows neither the names nor the
  contents of private files.
- **`never` files** are not stored.
- **Refs.** The current branch and all branch tips are one JSON file,
  `refs.json`, replaced atomically. One file means no ref can be half
  updated, and no branch name ever becomes a file path.
- **Journal.** `journal.jsonl` is append-only and is written before refs
  move, so `sc undo` can always find the previous tip. Each line carries the
  BLAKE3 hash of the line before it (`sc audit`).
- **Crash safety.** Writes go to a temp file, then fsync, then rename
  (`vault::write_atomic`). A crash before the refs update leaves the old
  history as it was, and orphan objects are harmless. Covered by
  `history::t40_*` and `t41_*`.
- **Local state.** `local/` is client-only and never synced. It holds each
  commit's private manifest (so `sc status` works without the vault key)
  and any merge in progress.
- **Merge.** Merges are three-way from the best common ancestor, file by
  file, then line by line for text. A clean merge commits at once. A
  conflicting one writes markers and waits for `sc commit`.
- **Log order.** Newest first, and a parent is never listed before its
  children.
- **Paths from trees** are checked before any file is written. A path is
  refused if it contains `..`, is absolute, has a drive letter or a
  backslash, or contains `.sc`/`.git` (in any case, at any depth, including
  8.3 short names like `GIT~1`). Device names, a trailing dot or space, and
  paths that collide by case are refused too. Commit applies the same rules,
  so a tree that works on one OS works on every OS (`t42_*`, `rt_h3*`).

Measured on one Windows 11 laptop, debug build: commit, branch, switch and
merge of a small tree each take under 50 ms. Larger trees are the subject
of BUILD.md 2, 3 and 3b.

## Choices worth revisiting
- Chunks are fixed-size. Content-defined chunking would dedupe edited large
  files better; decide with the large-commit work in BUILD.md.
- The packet decoder copies payloads; zero-copy may matter at bulk scale.
  Measure first.
- Trees are flat path maps and commits read whole files into memory: fine
  for code, not for BUILD.md section 3 (huge assets). Chunked, streamed blobs
  come with that work.
- `log`, `who` and `evidence` walk the whole history. An index of commits
  will be needed at scale.
- Governance is enforced on the client only until the server exists (see
  [governance.md](governance.md) "Limits").
- One vault per key. Sharing private data between people needs key sharing,
  which is not designed yet.
