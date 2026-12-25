# Audit: the host's server (2026-12-23)

By the session that wrote it; the red team by another session is still to do,
and must be done before the host is reachable from outside ROMA's network.

**Scope:** `crates/sc-host`: `server`, `gate`, `run`, the systemd unit;
`crates/sc`: `sync`, `host`, `Framed::recv_header`, two new frame kinds.
New in this crate, already used by `sc`: `tokio`, `tokio-rustls`, `rustls`.

| Question | Answer |
|----------|--------|
| What can a stranger make the host do? | A TLS handshake, one hello of at most 4 KB, `health`, and `ready`, whose work is done once a second at most. |
| What does a stranger learn? | That a host is there, its certificate, whether it is ready and which of four parts is not. |
| Is every request checked? | `request` handles each kind by name; all but `health` and `ready` go through `still`, repositories through `may`, both asking the database. |
| Can one client block others? | Database and disk work runs on threads of its own, 64 at once; each step has a time limit. |
| What if a task panics? | Only its connection ends. |
| Client certificates | Optional, on top of the token. They are not tied to an account yet. |

**Not tested:** the systemd unit under a running systemd (only `systemd-analyze
verify` and `security`, which gives 1.2, "OK"), Windows, a real network, days of
running, a client that never reads its answer.
