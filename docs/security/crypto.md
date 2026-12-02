# Cryptography choices

Which primitives and libraries SourceControl uses, and why. Nothing here is
new cryptography: each item is a standard construction from a maintained
library. Adding or replacing one goes through the research stage of
[../agents/workflow.md](../agents/workflow.md).

| Job | Choice | Crate (version in Cargo.lock) | Why | Audit status |
|-----|--------|-------------------------------|-----|--------------|
| Seal data at rest | XChaCha20-Poly1305 AEAD, random 192-bit nonce | `chacha20poly1305` 0.11 (RustCrypto) | Fast in pure Rust on every platform, no AES hardware needed; 192-bit nonces make random nonces safe at any realistic volume. | NCC Group reviewed RustCrypto's ChaCha20Poly1305 in Feb 2020 ([report](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/)). That covered an older version (0.4 era); 0.11 has not been re-audited as far as we know. |
| Derive subkeys | HKDF-SHA256 (RFC 5869) | `hkdf` 0.13, `sha2` 0.11 | Standard KDF; one master key gives independent keys per job. | No standalone audit known. Small, widely used. |
| Private object ids | BLAKE3 keyed mode | `blake3` 1.8 | Fast hashing for big game assets; keyed so a server cannot confirm a guess of a file's contents. | No third-party audit known. Reference implementation by the designers; very widely deployed. |
| Public object ids | BLAKE3 (unkeyed) | `blake3` 1.8 | Anyone can verify public content. | As above. |
| Transport | TLS 1.3 only, optional mutual TLS, ALPN `sc/1` | `rustls` 0.23 with the `ring` provider, `tokio-rustls` 0.26 | Standard protocol; no TLS 1.2 fallback; client certificates identify agents. | Cure53 audited rustls in 2020 ([report](https://cure53.de/pentest-report_rustls.pdf)); rustls is now widely used in production. The current version has had no full re-audit we know of. |
| Randomness | OS CSPRNG | `getrandom` 0.4 | Direct OS source. | Small; widely used. |
| Key memory | Wipe on drop, redacted `Debug` | `zeroize` 1.9 | Limits how long keys sit in memory. Not a guarantee: copies made by the OS or allocator are out of reach. | n/a |

## Constructions
- **Seal format:** `version(1) || nonce(24) || ciphertext || tag(16)`. The
  AAD is not stored; the caller supplies it (object id, or a fixed role
  label for the index), so a sealed blob cannot be moved to another role.
- **Vault keys:** one random 256-bit master key per vault, kept in a key file
  outside the repo (`SC_VAULT_KEY_FILE`). HKDF derives separate keys for
  object encryption, object ids and the key check.
- **Key check:** `vault.json` stores a keyed BLAKE3 of a constant under its
  own subkey. It tells a wrong key apart from corruption and reveals nothing
  usable: the master key is random, so there is nothing to brute-force.

## Not used, and why
- AES-GCM: fine where AES hardware exists, but nonce misuse is catastrophic
  and 96-bit random nonces need counting. XChaCha avoids both.
- Passphrase-derived keys (Argon2id): not needed yet; agents use key files.
  Add through the research stage when humans need passphrases.
- Signatures (Ed25519): not needed yet. Signed commits and agent identity
  belong to the work in [BUILD.md](../../BUILD.md).
- Custom handshakes or "lightweight" protocols: never.

## Decided by Pranav
- TODO(Pranav): where vault keys live for people (OS keychain, hardware key,
  or key file). Default: key file with owner-only permissions.
- TODO(Pranav): key rotation and recovery policy (what happens if a key file
  is lost). Default until decided: a lost key means lost private data; keep a
  backup of the key file offline.
