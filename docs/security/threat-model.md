# Threat model

What SourceControl protects, from whom, and how. Each threat has an id. A
threat marked mitigated names the test that proves it; one that is not is
listed honestly. Update this page in the same PR as any security change.

## Assets
1. Contents of private files and vault secrets.
2. Vault key files and TLS private keys.
3. Integrity of stored data: what you read back is what was written.
4. The public view: it must hold only what was meant to be public.

## Attackers
| Attacker | Can | Cannot (assumed) |
|----------|-----|------------------|
| **Public reader** | Read everything public, forever. | Reach the server's private storage. |
| **Network attacker** | Read, drop, change and replay traffic. | Break TLS 1.3 or forge a certificate from our CA. |
| **Hostile or breached server** | Read, change, delete, reorder, roll back anything it stores; serve different data to different clients. | Get key files (they never leave clients). |
| **Malicious or confused agent** with valid credentials | Commit anything it is allowed to; craft hostile file names, policy files and content. | Read other vaults without their key. |
| **Local attacker** on a client machine | Read files its user can read. | (Out of scope: a compromised client can read that client's keys.) |

## Threats
| Id | Threat | Status | Mitigation | Test |
|----|--------|--------|-----------|------|
| T1 | Server flips bits in stored ciphertext | Mitigated | AEAD on every object; keyed-hash id re-checked after decrypt | `redteam::t1_every_tampered_byte_is_detected` |
| T2 | Server swaps, truncates or reorders objects | Mitigated | Object id in AAD; manifest lists chunks in order with total length | `redteam::t2_swapped_or_truncated_objects_are_detected` |
| T3 | Server sends huge objects to exhaust memory | Mitigated | Size caps before reading (chunk 1 MiB + overhead, metadata 64 MiB) | `redteam::t3_oversized_object_is_refused_without_reading_it_all` |
| T4 | Wrong key, or forged `vault.json`, opens a vault | Mitigated | Key check; objects sealed under subkeys of the real master | `redteam::t4_wrong_key_and_forged_header` |
| T5 | Server rolls the index back to an older version | **Partly**: detectable, not prevented | Index carries a write counter; a client that remembers the highest counter can detect rollback. Nothing remembers it yet. | `redteam::t5_index_rollback_is_visible_through_the_counter` |
| T6 | Entry names escape the vault directory | Mitigated | Names live only inside the encrypted index; files are named by hash | `redteam::t6_path_like_names_stay_inside_the_vault` |
| T7 | Policy file publishes keys or `.env` files | Mitigated | Built-in never-list, case-insensitive, cannot be overridden | `redteam::t7_policy_cannot_publish_hard_never_paths` |
| T8 | Secret committed into a public file | **Partly** | Pattern scanner blocks known shapes. Misses secrets with no recognisable shape, split across lines, or encoded (base64, hex). | `redteam::t8_secret_shapes_in_public_files_block`, `scan::tests` |
| T9 | Malformed policy fails open | Mitigated | Parse errors stop the check | `redteam::t9_bad_policy_is_an_error` |
| T10 | Network attacker reads or changes traffic | Mitigated | TLS 1.3 only, our own CA roots only, server name checked | `transport::server_from_another_ca_is_refused`, `transport::wrong_server_name_is_refused` |
| T11 | Downgrade to TLS 1.2 or older | Mitigated | Only TLS 1.3 is configured on both sides | `transport::tls12_client_is_refused` |
| T12 | Unknown client connects | Mitigated when mTLS is on | Server requires a client certificate from our CA | `transport::client_without_certificate_is_refused` |
| T13 | Hostile frame lengths exhaust memory or desync the stream | Mitigated | Header validated before payload allocation; 1 MiB cap; truncated frame is an error | `transport::oversized_frame_header_rejected_before_allocation`, `transport::truncated_frame_is_an_error_not_a_clean_close`, `packet::tests` (proptest) |
| T14 | Key file readable by other users | Mitigated on Unix | Refuse key files with group/other permissions | `config::tests::world_readable_key_refused` |
| T15 | Report page runs injected script from a file name | Mitigated | Every value HTML-escaped; CSP pins the one inline script by hash | `report::tests::escapes_hostile_paths` |
| T16 | Secrets leak through error messages or logs | Mitigated for keys | `Key` has redacted `Debug`; findings never include the secret | `crypto::tests::debug_never_prints_key`, `report::tests::never_shows_secret_values` |
| T17 | Two writers corrupt the index | Mitigated | Exclusive lock file; second writer is refused, not merged | `vault::tests::concurrent_writer_is_refused_not_lost` |
| T18 | Crash mid-write leaves a half-written file | Mitigated by design | Write to temp, fsync, rename, fsync dir | Not tested by fault injection yet |
| T19 | Server serves different data to different clients (fork attack) | **Not mitigated** | Needs signed, chained history shared between clients. See BUILD.md. | none |
| T20 | Compromised client key | **Not mitigated** | No rotation or revocation yet. See crypto.md TODO(Pranav). | none |
| T21 | Traffic analysis: sizes and timing of private uploads | **Not mitigated** | Accepted for now; see data-placement.md | none |
| T22 | Stale lock file after a crash blocks writers | Known limitation | Error says how to clear it | none |
| T23 | Key material copied by OS (swap, core dumps) | **Not mitigated** | `zeroize` only clears our copies | none |

## Assumptions
- Our dependencies in [crypto.md](crypto.md) are correct.
- Client machines are not compromised.
- The CA private key is kept offline and is not in any repository.

Red-team results: [redteam/](redteam/). Audits: [audits/](audits/).
