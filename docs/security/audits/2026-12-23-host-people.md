# Audit: accounts, tokens, limits and record of the host (2026-12-23)

By the session that wrote it; the red team by another session is still to do.

**Scope:** `crates/sc-host`: `accounts`, `limits`, `quota`, `record`, `places`,
the commands for them; `sc-host-token` in `crates/sc/src/scan.rs`. No new
dependencies.

| Question | Answer |
|----------|--------|
| New cryptography? | None. Tokens are hashed with BLAKE3's key-derivation mode under a fixed label of their own, record lines with another, both already in use here (crypto.md). A slow password hash is not needed: 256 random bits cannot be guessed. |
| Can timing tell a stranger about a token? | The lookup is by hash; how far a wrong hash matches says nothing about the token. |
| Where is a token in the clear? | In the memory of the command that makes it and on its output, once. It is not wiped from memory afterwards. |
| One place that decides? | `accounts::allow` and `sign_in`, sharing one condition for "works now". |
| What if the database cannot answer? | An error, never a yes. |
| Clock set back? | Expired stays expired within one run (`clock::now_ms`); after a restart the machine's clock counts. |
| Who can add people? | Whoever can write the data directory. There is no way over the network. |

**Not covered:** someone with root on the host; roles (BUILD.md section 10);
the limits' real numbers, which are guesses until the server runs.
