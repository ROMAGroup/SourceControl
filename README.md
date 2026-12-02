# SourceControl
Proprietary version control system, built for AI agents first.

Public repositories can still hold private work: files marked private are
encrypted before they leave your machine, so the server only ever stores
ciphertext. Keys and `.env` files are never stored at all.

## Status
Early. The security foundation works and is tested; commit history, the
server and the review flow are not built yet. See [BUILD.md](BUILD.md).

## Try it
```sh
cargo run -p sc -- check .                       # what would this repo publish?
cargo run -p sc -- check . --html report.html    # same, as a page
export SC_VAULT_DIR=/tmp/sc-vault SC_VAULT_KEY_FILE=/tmp/sc-vault.key
cargo run -p sc -- key new "$SC_VAULT_KEY_FILE"
cargo run -p sc -- vault init --recovery-out /tmp/sc-recovery.key
echo "fake value" | cargo run -p sc -- vault put demo-token
cargo run -p sc -- vault list
```

## Keys
Keep the everyday key in a password manager (it is one line of text; set
`SC_VAULT_KEY` to it instead of using a file if you like). Keep the recovery
key somewhere else. Lost the everyday key: `sc vault recover`. Think a key
leaked: `sc vault rotate`. Lose both and nobody can open the vault, by design.

## Docs
- [AGENTS.md](AGENTS.md): build, test and repo rules
- [docs/design.md](docs/design.md): how it works
- [docs/security/](docs/security/): threat model, crypto, what lives where
- [docs/agents/workflow.md](docs/agents/workflow.md): research, test, audit and red-team workflow

## License

Copyright (c) 2026 ROMAGroup. All rights reserved.

The source code is public so people can read it, but it is not open source. You may not copy, modify, distribute, or reuse any part of it without written permission from ROMAGroup. See [LICENSE](LICENSE).
