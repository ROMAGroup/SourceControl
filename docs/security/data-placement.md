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
- Landing queue keys (`sc-queuer-key-v1:`): held by who may put a branch in
  line, an agent too: one each. The scanner blocks them in public files.
- `local/`: client only. It caches each commit's private path list and
  hashes so `sc status` works without the key. It is never synced, and a
  server must refuse it.
- What decides what `sc` does with the person's rights is not in the project,
  where an agent can write, but in `~/.sc` (`$SC_HOME`): `merges/` (a hash of
  each merge in progress), `kept/` (Git's copies of the public repositories
  pulled from) and `tmp/` (passing copies, private files among them, removed
  when a command ends and, after a crash, a week later). The app keeps text there
  that is typed and not saved yet (`app-unsaved/`), in the clear, as the file
  itself will be: it can be of a private file. So can the conditions of the lines
  where a debugged program stops, which are there too, one file for each
  repository, until the person takes them away or the app has not seen the
  repository for a month. Only the person can open that
  folder, as with the keys beside it; where it cannot be closed to others,
  nothing is kept there, and the app says so. The sandbox of agents closes it to them;
  one that was given the whole computer, or that the person runs without `sc`,
  can read it like the file itself. The text goes away when it is saved or
  when the person deletes it in the app's list of repositories. The folder has
  a `CACHEDIR.TAG`, so that a backup can leave it out; whoever backs up or syncs
  `~/.sc` without that has the text in the clear in there
  ([how to leave it out](../private-files.md#keys-and-backups)). On Windows an
  older app did not close the folder itself: only the person's own folder around
  it kept others out, which an `SC_HOME` elsewhere may not. The app closes what
  such a one left when it lists what is kept or opens a repository.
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
- Nor does a path: rules that open what the rules before kept closed are
  refused in the same way, also when no such file is there. The next one
  would be public, and nobody would have been asked.
- The same goes for every other way a branch gets rules: a merge, push, pull,
  landing, import from Git, a history rewritten on GitHub, an undo. What
  comes with a commit for which a person said `--allow-exposure` is no
  question again, until that commit is undone. Otherwise the branch stays
  where it is, and a person runs the same command with `--allow-exposure`
  (`sc land` takes no change of rules at all).
- That yes is for the rules it was said about. A rule added since, which keeps
  a part of the same folder closed, is asked about when a merge drops it.
- An undo is unasked when every commit it takes off is by whoever undoes it.
  Someone who only brought a commit here, by a merge, a pull or a push, is
  asked like anyone else, a person too.
- The question names everything one yes covers: the files, and what the rules
  open for files to come. The same is told afterwards.
- Git commits carry no such yes, so each repository that imports them asks
  once. Private rules can only be compared where the vault is.
- No matching rule: `private`. Forgetting a rule never publishes a file,
  but a broad `public **` line makes every later private rule matter: check
  with `sc check` that private files show as private.
- Always `never`, whatever the rules say: `.env`, `.env.*` and `*.env`
  (except `.env.example`), `.envrc`, `.netrc`, `_netrc`, `.git-credentials`,
  `.aws/credentials`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.pgpass`,
  `.htpasswd`, `*.pem` (except `*.example.pem`), `*.key`, `*.p12`, `*.pfx`,
  `*.ppk`, `id_rsa*`, `id_ecdsa*`, `id_ed25519*`, `*.keystore`, `*.jks`.
  Matched case-insensitively.

Check a tree with `sc check [root]` (`--json` for agents, `--html report.html`
for people, `--strict` to fail on review items too).

### What a pattern means
Like `.gitignore`, and the same for every rule in `.sc-visibility` and
`.sc-governance`:
- `*` and `?` stay inside one folder; `**` crosses them. `?` is one
  character, also `é` or `日`. `[abc]`, `[a-z]` and `[!abc]` are one of a few.
- With no `/` a pattern matches at any depth; a leading `/` holds it to the
  root, and so does one inside it. It covers everything in a folder it names.
- `{a,b}` is a choice, as if the rule were written once with each, and it can
  be empty: `{,old-}secret/**` is `secret/**` and `old-secret/**`.
- Rules that close or guard something ignore case, as Windows and macOS do,
  in every alphabet. `public` rules do not, and any `/` in one holds all its
  choices to the root: in doubt, less is open.
- Rules and paths are compared in Unicode NFC.
- A pattern that could match no file (`./x`, `a//b`, `..`), that uses `\`, or
  that cannot be read is refused with its line, never skipped. In a
  `.sc-governance` from before that was checked, `./x`, `a//b` and `a\b` are
  read as what they plainly mean.

`tests` in `crates/sc/src/pattern.rs` compare this with a second, simpler
reader on thousands of made-up patterns.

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
