# Cryptography choices

Which primitives and libraries SourceControl uses, and why. Nothing here is
new cryptography: each item is a standard construction from a maintained
library. Adding or replacing one goes through the research stage of
[../agents/workflow.md](../agents/workflow.md).

| Job | Choice | Crate (version in Cargo.lock) | Why | Audit status |
|-----|--------|-------------------------------|-----|--------------|
| Seal data at rest | XChaCha20-Poly1305 AEAD, random 192-bit nonce | `chacha20poly1305` 0.11 (RustCrypto), called only by `crates/sc-seal` | Fast in pure Rust on every platform, no AES hardware needed; 192-bit nonces make random nonces safe at any realistic volume. | NCC Group reviewed RustCrypto's ChaCha20Poly1305 in Feb 2020 ([report](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/)). That covered an older version (0.4 era); 0.11 has not been re-audited as far as we know. |
| Derive subkeys | HKDF-SHA256 (RFC 5869) | `hkdf` 0.13, `sha2` 0.11 | Standard KDF; one master key gives independent keys per job. | No standalone audit known. Small, widely used. |
| Private object ids | BLAKE3 keyed mode | `blake3` 1.8 | Fast hashing for big game assets; keyed so a server cannot confirm a guess of a file's contents. | No third-party audit known. Reference implementation by the designers; very widely deployed. |
| Public object ids | BLAKE3 (unkeyed) | `blake3` 1.8 | Anyone can verify public content. | As above. |
| Transport | TLS 1.3 only, optional mutual TLS, ALPN `sc/1` | `rustls` 0.23 with the `ring` provider, `tokio-rustls` 0.26 | Standard protocol; no TLS 1.2 fallback; client certificates identify agents. | Cure53 audited rustls in 2020 ([report](https://cure53.de/pentest-report_rustls.pdf)); rustls is now widely used in production. The current version has had no full re-audit we know of. |
| HTTPS to outside sites | TLS 1.3 or 1.2, system roots | `ureq` 3 over the same `rustls` and `ring`; `rustls-native-certs` 0.8 reads the roots | Reads the web and GitHub ([outside.md](../outside.md)). Sites we do not run need 1.2 at times. | No audit of `ureq` known; the TLS is rustls (above). |
| Approval signatures | Ed25519 (RFC 8032) | `ring` 0.17 (already the rustls crypto provider) | Standard signatures, deterministic, small keys; already in the dependency tree, so no new library. A person's approver key is a 32-byte seed in `sc-approver-key-v1:` text. Check results (`sc-runner-key-v1:`) and what is put in the landing queue (`sc-queuer-key-v1:`) are signed the same way, each over a text that begins with what it is for. | `ring`'s Ed25519 comes from BoringSSL; no audit of ring itself known. Research: [research/business-control.md](research/business-control.md). |
| Share a repository's keys between people | HPKE (RFC 9180), authenticated mode: X25519, HKDF-SHA256, ChaCha20-Poly1305 | `hpke` 0.15, `x25519-dalek` 3 | A standard, in the exact form needed: sealed for one person, by one person. | Cloudflare reviewed `hpke` 0.8; the present version and `x25519-dalek` 3 have no audit we know of. Research: [research/sharing-keys.md](research/sharing-keys.md). |
| The host's tokens and record; the tag of a ring's key and the promise of a list of private files | BLAKE3 `derive_key`, one label each | `blake3` 1.8 | A token is 256 random bits, so a fast hash is enough; the record's lines are chained with it. A ring's key and the salt of a promise are 256 random bits too. | As above. |
| Git object ids, checked on import | SHA-1 or SHA-256, as the Git repository uses | `ring` 0.17 (as above) | Not our choice: it is what Git's ids are. Finds a file that was swapped in a Git folder. Two files made to have the same SHA-1 pass it; where it matters the list of [made-up keys](../git-bridge.md#keys-that-are-made-up) also has the BLAKE3 id. | As above. |
| Randomness | OS CSPRNG | `getrandom` 0.4 | Direct OS source. | Small; widely used. |
| Key memory | Wipe on drop, redacted `Debug` | `zeroize` 1.9 | Limits how long keys sit in memory. Not a guarantee: copies made by the OS or allocator are out of reach. | n/a |

## Constructions
- **Seal format:** `version(1) || nonce(24) || ciphertext || tag(16)`. The
  AAD is not stored; the caller supplies it (object id, or a fixed role
  label for the index), so a sealed blob cannot be moved to another role.
- **Vault keys (key slots):** each vault has a random 256-bit data key that
  no person sees. HKDF derives the object-encryption and object-id subkeys
  from it. `vault.json` holds the data key sealed once per slot (`primary`,
  `recovery`) under a subkey of that slot's user key, with the slot name in
  the AAD. User keys are random 256-bit keys in prefixed text
  (`sc-vault-key-v1:`, `sc-recovery-key-v1:`), from a file
  (`SC_VAULT_KEY_FILE`) or the environment (`SC_VAULT_KEY`). Design and
  sources: [research/key-recovery.md](research/key-recovery.md).
- **Header MACs (format 2):** each slot stores `check`, a keyed BLAKE3 MAC
  (key: HKDF subkey of the data key) over its length-prefixed name and
  wrapped key; the header stores `names_mac` over the sorted slot names.
  Whoever holds any slot's key can verify every slot and that none was
  removed, added or renamed. Format-1 vaults (no slots) still open.
- **Changing a key re-encrypts:** replacing a slot's key copies every entry
  into a new data key, so an old key plus an old `vault.json` opens nothing
  written afterwards.

- **Private files on a host:** each is in a pack: `sc-pack-1`, 16 bytes that
  name the key, a random salt of 16 bytes, then pieces of 1 MiB in the seal
  format above. The key is an HKDF subkey of a ring key. The AAD is the
  repository, the commit's token, the salt, the piece's number and whether it is
  the last. A ring is `sc-ring-1`, a tag of 32 bytes made from its key (BLAKE3
  `derive_key`) that says which key opens it, then the text in the seal format
  under an HKDF subkey of that key, with the repository and the ring's number as
  AAD. For each member: `sc-ring-1`, the sender's public key, the number, HPKE's
  encapsulated key and the sealed key, with the repository, the number and the
  BLAKE3 hash of the ring's bytes as AAD
  ([../private-files.md](../private-files.md)).
- **The token of a commit with private files:** BLAKE3 `derive_key` over 32 random
  bytes and the list of paths and hashes, each with its length before it, cut to
  16 bytes and written in capitals. The random bytes stay beside the list, sealed.

## Not used, and why
- AES-GCM: fine where AES hardware exists, but nonce misuse is catastrophic
  and 96-bit random nonces need counting. XChaCha avoids both.
- Passphrase-derived keys (Argon2id): not needed; keys are random and live in
  a password manager. Generated keys can't be weak.
- Signatures (Ed25519): not needed yet. Signed commits and agent identity
  belong to the work in [BUILD.md](../../BUILD.md).
- Custom handshakes or "lightweight" protocols: never.

## Decisions
- Keys live in a password manager such as Bitwarden (2026-12-01).
- A lost key is recovered with a separate recovery key; losing both loses the
  data (2026-12-01). Implemented as key slots.
- TODO(lead): switch the TLS provider from `ring` to one with
  post-quantum key exchange (`aws-lc-rs`)? rustls 0.23.48 deprecated ring's
  provider for lacking it. Default: stay on `ring` (deprecation allowed in
  `transport.rs`) until decided; switching adds a C/assembly dependency.
- TODO(lead): whether a team-level recovery (split between people, or an
  admin slot) is wanted once more people share vaults. Default: no.
