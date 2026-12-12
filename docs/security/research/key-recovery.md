# Research: recovering from a lost vault key

Question (studio lead, 2026-12-01): people keep vault keys in a password manager
such as Bitwarden. If a key is lost, there should be a way to recover or
reset it, checked by some master key; losing that master key means the data
is gone. Is that good security, and what should we build?

## Short answer
Yes. The proposed idea is the standard design, often called envelope encryption
with key slots. It is how LUKS, BitLocker and 1Password handle the same
problem. We build it with one change: the "master key" is a **recovery key**
that the tool generates. People don't choose it, and it is kept somewhere
other than the everyday key.

## How proven systems do it
| System | Data key | What unlocks the data key | Lost everything |
|--------|----------|---------------------------|-----------------|
| LUKS2 (Linux disk encryption) | One random volume key | Up to 32 keyslots, each wrapping the volume key under a passphrase or key file. Remove a slot to revoke it. | Data gone. Removing a slot does not protect against someone who copied the old header; changing the volume key needs full re-encryption. [format spec](https://kernel.googlesource.com/pub/scm/utils/cryptsetup/cryptsetup/+/dcce2edc4f242f7bcb8c47ef90c68f9eb36a147e/docs/LUKS2-format.txt), [cryptsetup(8)](https://man.archlinux.org/man/cryptsetup.8.en) |
| BitLocker (Windows) | Full-volume key, wrapped by a volume master key | Several "protectors": TPM, PIN, and a generated 48-digit recovery password, which can also be escrowed with an admin. | Data gone. [recovery overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/recovery-overview), [FAQ](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/faq) |
| 1Password | Account keys | Account password plus a generated Secret Key, printed on an Emergency Kit. Recovery codes added in 2024. Team admins can start recovery for members. | Data gone. [security design](https://agilebits.github.io/security-design/), [Secret Key](https://support.1password.com/secret-key-security/), [recovery codes](https://blog.1password.com/introducing-1password-recovery-codes) |

What they share:
1. Data is encrypted once, under a random **data key** that nobody ever sees.
2. The data key is stored several times, each copy **wrapped** (encrypted)
   under a different key: everyday use, recovery, and sometimes an admin.
3. Recovery keys are **generated**, high-entropy, and stored apart from the
   everyday key, usually on paper or with a different person or service.
4. Losing a key and leaking a key are handled differently:
   - **Lost:** unwrap with the recovery key, issue a new everyday key, and
     delete the old wrap. This is quick and touches no data.
   - **Leaked:** the attacker may already hold the data key, so new wraps
     don't help. You must re-encrypt under a **new data key** (LUKS calls
     this reencrypt). Anything the attacker already copied stays readable
     to them. Nothing can fix that.
5. Losing every way in means the data is gone. That is the price of the
   provider never being able to read it.

## Options for SourceControl
| Option | For | Against |
|--------|-----|---------|
| A. No recovery (today) | Simplest | One lost Bitwarden entry loses the vault |
| B. Server-side escrow (server can reset) | Easy for people | The server could then read private data, which breaks our main promise |
| **C. Key slots: everyday key + generated recovery key** | Proven (LUKS, BitLocker, 1Password); server still never reads data; recovery is offline | Lose both keys and the data is gone (the studio lead accepts this) |
| D. C plus split recovery (Shamir, for example 2 of 3 people) | No single person can recover alone, and one lost share is survivable | Needs a vetted secret-sharing library and a team process. Later, if the team grows. |
| E. Recovery passphrase instead of a generated key | Memorable | People pick weak ones; needs Argon2id and still loses to offline guessing. Not now. |

## Recommendation: C
- `sc vault init` creates a random data key and two slots: **primary** (the
  everyday key, kept in Bitwarden) and **recovery** (a second random key,
  shown once, kept somewhere else: printed, or a separate Bitwarden account
  or organisation).
- `sc vault recover` uses the recovery key to issue a new primary key. It
  also re-encrypts every entry under a new data key, because a lost key may
  be found by someone else, and replacing only the slot does not stop anyone
  holding an older copy of `vault.json` (the server, a backup). The red team
  showed this (RK-2). Vaults hold secrets and small files, so the copy is
  cheap. The old vault is kept beside the new one until a person deletes it.
- `sc vault rotate` is for a **leaked** key. It re-encrypts everything under
  a new data key and issues new primary and recovery keys. The old vault is
  kept beside it until a person deletes it (never lose data).
- Both key files carry a recognisable prefix (`sc-vault-key-v1:`,
  `sc-recovery-key-v1:`) so the secret scanner blocks them anywhere public.
- Keys can come from `SC_VAULT_KEY` (the key text, for example from the
  Bitwarden CLI) instead of a file, so a key never has to touch disk.
- `vault.json` is authenticated: each slot carries a MAC under a data-key
  subkey, and the list of slot names has one too, so a server cannot drop,
  add or rename a slot without the next open failing (RK-3, RK-4).
- Built from the same audited primitives as before: XChaCha20-Poly1305
  wraps, HKDF subkeys, keyed BLAKE3 MACs. No new cryptography.

What would change this: more than a few people sharing one vault (then
consider D, plus per-person slots), or a legal need for the company to recover
a departed person's vault (then an admin slot, which the studio lead decides).

## Not verified
- I did not re-read the full 1Password and BitLocker papers. The table
  summarises their public docs at the links above.
- Bitwarden's own CLI behaviour was not tested here.
