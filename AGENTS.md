# AGENTS.md

Guidance for coding agents (and humans) working in this repository. For what kanata is, read
[README.md](README.md).

## Commands

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tests/netns/run.sh        # real interception in a network namespace; needs root, not in CI
tests/netns/policy-drop.sh tests/netns/replies.sh   # the generated rules; needs root
```

If you change the configuration types, regenerate the schema; a test fails when it is stale:

```sh
cargo run -p kanata -- schema > docs/schema/config.schema.json
```

If you change the assertion format, regenerate the published test vectors; a test fails when they
are stale:

```sh
KANATA_UPDATE_VECTORS=1 cargo test -p kanata assertion
```

If you change the admin API, update `crates/kanata/src/openapi.rs` and regenerate:

```sh
cargo run -p kanata -- openapi > docs/openapi.json
```

## Where things go

- Decisions that do not need HTTP (validation, effective rules, evaluation, planning) belong in
  `kanata-policy`, with unit tests there.
- Secret sources implement `kanata_secrets::Provider`; caching, expiry and limits stay in the
  common layer, not in providers.
- State that decisions depend on goes through `kanata_store::Store` with conditional writes only.
- End-to-end checks run the proxy in-process (`crates/kanata/tests`); use `upstream.connect_to`
  and loopback ranges rather than real network access.

## Conventions

- Conventional Commits in English, scoped by crate or area: `feat(policy): ...`, `fix(proxy): ...`.
- Small, focused commits.
- Code comments and documentation in English. User documentation lives in `docs/` and changes
  with the behavior it describes.
- Security-sensitive code: clients are untrusted. Real secret values must never reach clients,
  logs, the admin API or disk (see the invariants in docs/deployment.md).
