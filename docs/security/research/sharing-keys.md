# Research: private files on a host that must not read them

Question (studio lead, 2026-12-23): the host can be any machine, people reach it
from anywhere, and private files have to work through it. Who holds the keys?

## Short answer
Each person holds their own. The files are encrypted once under keys of the
repository, and those keys are sealed for each member's public key with HPKE
(RFC 9180) in its authenticated mode. The host stores both and can open
neither. People tell each other their public keys; the host is never asked
whose key is whose.

## Options
| Option | For | Against |
|--------|-----|---------|
| The host has a vault and its key | Nothing to exchange | Whoever gets into the machine, or its backup, reads everything |
| One key for all, passed round | Simple | Nobody can be taken out; it ends up in a chat |
| Keys sealed for each person **(chosen)** | The host learns nothing; one person can be let in or taken out | Two people have to exchange a line each |
| MLS (RFC 9420) | Leaving and healing after a theft, for large groups | Made for messages that are read once. A new member must read old files too, which takes a key history beside it: most of the work for none of the gain. The libraries are large |
| `age` files for several recipients | Known format | A recipient cannot tell who made it, so the host could make a ring of its own and read what is written from then on. It would need signatures on top |

git-crypt and SOPS work like the chosen one, with GPG or `age` keys in the
repository and no answer to who added them. 1Password's shared vaults and
Keybase work the same way too; Keybase adds a public log to notice false keys.
With a team that can talk, exchanging the keys does the same.

## Why the authenticated mode
Sealing to a public key alone says nothing about the sender. A host could then
seal a ring with a key it knows for every member, as a newer number, and wait.
With the sender's key as part of it, the ring opens only as "from ada", and
`sc` takes it only if ada is in the ring it has or was accepted by hand. RFC
9180 section 9.1 lists what this does not give: someone who steals bob's own
secret key can make rings for bob that look like ada's. They read bob's files
already.

## One list, or one for each
At first each member got the whole ring sealed for them alone. A review
(2026-12-24) showed what a member who is about to be taken out makes of that:
give two people different lists, make the ring too large for the others to read,
or let in a second key of their own under a name nobody notices. So:

- **One text.** The ring is encrypted once under a fresh key, and HPKE carries that
  key with the repository, the ring's number and the hash of the bytes. The cipher
  itself does not tie a text to one key (it is not "key-committing": two keys can be
  found that open the same bytes to two texts), so a tag made from the key stands in
  front and is checked. That is the usual remedy, with BLAKE3's key derivation.
- **One check.** The same function says what a ring is when one is made, sent,
  opened and kept. What one person can send is what everybody takes, or nobody.
- **On whose word.** Entries say who let whom in, so taking someone out can follow
  it. Signatures by who let someone in would prove that to third parties; here
  every member sees each step and works it out, which needs no new format.
- **A list for some only** cannot be ruled out by that: a member can still make a
  ring that opens for one person. It would take a log that all members compare
  (as Keybase or key transparency have). With a few people who talk, `sc` says
  when there may be one, and one command compares.

A commit's token is a commitment to its list of private files: BLAKE3 in its
key-derivation mode over 32 random bytes and the list, cut to 16 bytes. Finding two
lists for one token takes about 2^64 tries, and only a member who makes the commit
could use them.

## The library
`hpke` 0.15, by Michael Rosenberg, over the RustCrypto crates that are here
already (`chacha20poly1305`, `hkdf`, `sha2`) and `x25519-dalek`. It passes the
RFC's test vectors. Cloudflare reviewed version 0.8, and there has been
no audit of the present one that we know of. `ring` has X25519 but no HPKE to
the outside, and building it from parts would be cryptography of our own.
`rustls` has HPKE only with `aws-lc-rs`.

- `alloc`, `chacha`, `getrandom` and `x25519` are the only features on.
- X-Wing, the hybrid that also holds against quantum computers, has no
  authenticated mode in the crate or the standard. To look at again together
  with the TLS question in crypto.md.

## Leaving
Taking someone out gives a new key for what is written from then on. The old
files are not encrypted again: that person had them, a copy costs them nothing,
and a repository of large assets would be written anew each time. Every system
above does the same; what has to change is the secrets in the files.
