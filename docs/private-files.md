# Private files on a host

A host keeps everything of a repository, also its private files, and can read
none of them. Each person has a key of their own that never leaves their
vault. `sc push`, `sc pull` and `sc clone` do the rest.

Between two folders on one machine, private files go from vault to vault
instead (`sc push --to DIR`). Which files are private: `.sc-visibility`.
Why it is built this way: [research/sharing-keys.md](security/research/sharing-keys.md).

## Use
Once on each computer, for yourself:
```sh
sc private setup --recovery-out /media/usb/recovery.key   # a vault in ~/.sc
```
Then work as always. The first to push a private file can read it, and nobody
else. To let someone in, the two of you exchange two lines, by a way in which
you know it is the other: in person, on a call, in a chat you both use.
```sh
sc private key                              # they: "here is my key"
sc private share bob sc-person-v1:...       # you; it shows your own key
sc private accept --name ada sc-person-v1:...   # they, with that key
```
From then on both of you get all private files of the repository, old and new,
with every pull, and `sc` asks for nothing more.

| To | Do |
|----|----|
| see who can read them | `sc private members` |
| keep new ones from someone | `sc private remove bob` |
| work on another computer | `sc private setup` there, and share with it under another name (`ada-laptop`), or bring the vault and its key along |
| replace a lost computer | the same name with the new key: `sc private share ada sc-person-v1:...`, by anybody who is in. Alone? The recovery key opens the vault, and without either the files are gone |
| work without the key | nothing: public files come and go as always. To commit next to private files: `sc commit --skip-private`, which leaves them as they are |

An agent uses the vault that `SC_VAULT_DIR` and the key named with it give it,
never the one in your home directory, and it cannot share, accept or remove.

If a file of your own stands where a private one belongs, nothing is
overwritten: `sc` names it, and goes on once you moved it away.

## What the host sees
That there are private files, how many commits changed them and when, about how
much was added each time, and how many people can read them. A check result
(`sc verify`) says that a private test was put back, not which, and has no hash
of what the checks printed. `.sc-visibility`
is public and may name folders. It sees no contents, no file names, no hashes
and nobody's key but in public form.

## How it works
Private files travel as ordinary public files on a branch of their own,
`sc/private-files`, encrypted before they get there. So all a push does holds
for them too: going on after a break, limits, room, the record. `sc` keeps
that branch out of sight.

```text
p/<ab>/<token>/<part>   what the commit with that token added, in parts of 512 MB
r/<number>/<person>     the ring, sealed for one member
```
- **Pack.** A list of the commit's private files with their hashes, then the
  contents that its parents did not have. Encrypted in pieces of 1 MB with
  XChaCha20-Poly1305. Repository, commit, place and "this is the last piece"
  are part of what is checked, so nothing can be moved, cut or put elsewhere.
- **Ring.** The keys of the repository and who has them, sealed for each member
  with HPKE. It opens only if it comes from someone the reader knows: a member
  of the ring they have, or at first the one they accepted. An older one never
  replaces a newer one.
- **Leaving.** `sc private remove` makes a new key for what follows. What
  someone could read, they may have kept, so nothing is encrypted anew. Change
  secrets that were among it.

**What the host insists on:** the branch only ever grows, by files in those
places that begin like encrypted ones, and a commit with private files comes
only after they did. Whoever may push can add rubbish, but not change or remove
what is there. A pack that does not open is counted and said, and stops nothing
else.

## Limits
- A repository's private files are for all its members or none. Two groups
  need two repositories.
- The host can hold back the newest ring or files, as it can any push. What it
  shows is never wrong, only old.
- `sc` of before wrote names of private tests, and a hash of what was printed,
  into check results. It takes both out before it sends such a result. It cannot
  change a signed one, so that one is not sent: run `sc verify` again.
- Someone who may push, without a key, can make a commit that goes back to
  private files of an earlier one. It shows in the history as theirs.
- Private files take their room twice on a person's computer, in the vault and
  encrypted, besides the folder. The host has them once.
- A computer that records everything today and breaks X25519 one day, with a
  quantum computer, reads the rings it recorded. TLS here has the same limit
  ([crypto.md](security/crypto.md), Decisions).
- `sc` checks that a key was typed whole, not whose it is. That is why the two
  lines go between people, and not through the host.
