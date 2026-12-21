# AGENTS.md

twenty publishes static sites and HTML artifacts to Cloudflare Workers using R2 assets and Durable Object SQLite state.

## Boundaries

- Forbid unsafe Rust (`unsafe_code = "forbid"`).
- Keep `twenty-core` runtime-agnostic behind `AssetStore` and `StateStore`.
- Never commit personal paths, private domains, or real tokens. Use RFC 2606 domains in examples and tests.

## Rules

- Keep production code free of `unwrap`, `expect`, `panic!`, `dbg!`, `todo!`, `unimplemented!`, indexing slices, and wildcard imports.
- Preserve existing auth, grant, and visibility invariants.

## Verification

Run `cargo clippy --workspace --all-targets --offline -- -D warnings` and `cargo test --workspace --offline`.
