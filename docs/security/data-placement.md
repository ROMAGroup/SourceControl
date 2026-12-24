# What lives where

SourceControl repositories can be public and still hold private work. This
page is the rule for where every kind of data lives. The code enforcing it is
`crates/sc/src/policy.rs` (classes) and `crates/sc/src/vault.rs` (storage).

## The three places
| Place | Who can read it | What goes there |
|-------|-----------------|-----------------|
| **Public view** of a repository | Anyone | Files classed `public`, as plaintext, after passing the secret scan. |
| **Server storage** | The server operator, and anyone who breaks into the server | Public objects as plaintext; private objects as ciphertext only, named by keyed hashes. Never keys. |
| **Client only** (the machine of a person or agent) | That machine's user | Vault key files, `.env` files, TLS private keys, files classed `never`. |

The server is treated as honest-but-curious at best and hostile at worst: it
must never be able to read private files, and if it tampers with them the
client must notice (see [threat-model.md](threat-model.md)).

## Repository history (`.sc/`)
- `objects/`, `refs.json`, `journal.jsonl`, `approvals/`: public metadata
  and public file contents. Approvals hold names and public keys only.
- Private file contents and their paths: in the vault (see "History" in
  [../design.md](../design.md)). A commit only names a random token.
- `checks/`: public. Check results: commands, pass or fail and timings. What
  the checks printed is **not** stored, nor a hash of it, because it can quote
  private files; private test files are not named.
- A shared remote (`sc init --bare`) holds the same public parts, plus a
  vault of ciphertext beside it. It never holds `local/` data.
- Runner keys (`sc-runner-key-v1:`): held by CI or one person, never by an
  agent. The scanner blocks them in public files.
- `local/`: client only. It caches each commit's private path list and
  hashes so `sc status` works without the key. It is never synced, and a
  server must refuse it.
- Approver keys (`sc-approver-key-v1:`): client only, kept by one person.
  The scanner blocks them in public files.

## Classes, from `.sc-visibility`
```text
# class   glob                 last matching line wins
public    **
private   design/**
private   assets/unreleased/**
never     notes/personal/**
```
- `public`: stored in plaintext, shown in the public view. Blocked if the
  secret scan finds a credential; flagged for review if it finds a possible
  server address or the file is binary, where only readable text is checked.
- `private`: encrypted into the vault before leaving the machine. The server
  sees only ciphertext, sizes padded with Padmé (at most about 12% overhead,
  minimum 256 bytes), and how many chunks there are.
- `never`: not stored at all, not even encrypted. Stays on the machine.
- A file does not become more open unasked: whatever changed the rules (an
  edit, a pull, a merge, a switch, an undo), a commit that would publish a
  file that was `private` or `never` here, or store one that was `never`, is
  refused until a person confirms with `--allow-exposure`. To know that, `sc`
  keeps the names of such files and the hashes of their contents in
  `.sc/local/held.json`, which stays on this machine and only its owner can
  read (a hash confirms a guess of something short, like a PIN). The same for
  what `sc cat` and `sc vault get` give out: of a vault entry its hash, and
  its path only when it is written into the repository; nothing of one under
  16 bytes that is not.
- No matching rule: `private`. Forgetting a rule never publishes a file,
  but a broad `public **` line makes every later private rule matter: check
  with `sc check` that private files show as private.
- Globs work like `.gitignore`: `*` stays inside one directory and `**`
  crosses them; a pattern with no `/` matches at any depth; a leading `/`
  anchors to the root; a trailing `/` or a directory name covers everything
  inside. `private` and `never` rules ignore case (Windows and macOS do);
  `public` rules do not, so a case mismatch errs towards private. Rules and
  paths are compared in Unicode NFC.
- Always `never`, whatever the rules say: `.env`, `.env.*` and `*.env`
  (except `.env.example`), `.envrc`, `.netrc`, `_netrc`, `.git-credentials`,
  `.aws/credentials`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.pgpass`,
  `.htpasswd`, `*.pem` (except `*.example.pem`), `*.key`, `*.p12`, `*.pfx`,
  `*.ppk`, `id_rsa*`, `id_ecdsa*`, `id_ed25519*`, `*.keystore`, `*.jks`.
  Matched case-insensitively.

Check a tree with `sc check [root]` (`--json` for agents, `--html report.html`
for people, `--strict` to fail on review items too).

## What the server still learns about private data
Encryption hides contents, not everything. Be honest about this when a file is
sensitive:
- That an entry exists, roughly how big it is (Padmé-rounded), and when it changed.
- Which chunks two private files share (dedup is per vault).
- Where the upload came from (network address). Once uploads are tied to
  TLS client certificates (not built yet), also which agent or person sent it.
Entry names are inside the encrypted index, not visible to the server.
What a host learns: [../private-files.md](../private-files.md).

## Secrets that code needs
Vault key files start with `sc-vault-key-v1:` so the scanner blocks a key
pasted anywhere public. Secrets (API keys, tokens) are never files in the repo. Store them with
`sc vault put <name>` and read them at runtime from the environment. A secret
found by the scanner in a `private` file is flagged for review: it would be
encrypted, but it belongs in the vault as its own entry.

## Open decisions
- TODO(lead): which ROMA content is private by default in each repo (game
  design, unreleased art, studio data). Default: everything not explicitly
  `public` is private.
- TODO(lead): where the server runs and who operates it (it must hold at
  least 1 TB per repository). Server details never go in this repo.
