# twenty.sh

your own living web.

## Quickstart

Build the CLI and start a local server:

```bash
cargo build -p twenty-cli

./target/debug/twenty serve \
  --data-dir ./.twenty-data \
  --token dev-token \
  --signing-secret dev-signing-secret
```

Push any HTML file or static build folder (`Astro`, `Vite`, `Next.js` static export):

```bash
./target/debug/twenty push ./index.html \
  --server http://127.0.0.1:8787 \
  --token dev-token \
  --slug my-app \
  --public \
  --grant db={}
```

Bind a custom domain with DNS TXT proof:

```bash
./target/debug/twenty domain add my-app docs.example.com --token dev-token
./target/debug/twenty domain verify docs.example.com --token dev-token
```

Run `twenty serve --help`, `twenty push --help`, or `twenty domain --help` for all flags and environment variables.

## Two Runtimes, One Protocol

- **Standalone binary (`twenty serve`)**: Runs locally or on any VPS with SQLite and local disk or S3 storage.
- **Edge Worker (`crates/twenty-worker`)**: Runs the shared HTTP router and storage plugins on Cloudflare Workers or self-hosted `workerd` using R2 and Durable Objects.

Every app starts isolated with strict security headers and zero server access. Opt into capabilities per app with `--grant`: `id`, `db` (`append_only`, `max_rows`, `exports`), `fs`, `apps`, `self`, `invites`, and `security-headers` (`indexable`, `origins`, `frame_ancestors`, `cache_max_age`).

## Repository Layout

| Path | Role |
| --- | --- |
| [crates/twenty-core](crates/twenty-core) | Pure runtime-agnostic protocol, traits (`BlobStore`, `MetaStore`, `KvStore`, `Plugin`), `Twenty` engine, blob-backed stores, capability plugins (`id`, `db`, `fs`, `apps`, `self`, `invites`), security headers, and shared Axum HTTP router (native + `wasm32-unknown-unknown`). |
| [crates/twenty-cli](crates/twenty-cli) | Native `twenty` binary (`serve`, `push`, `domain`) and native adapters (local disk, S3/R2, SQLite, magic-link auth, Resend mailer, and DoH DNS verifier). |
| [crates/twenty-worker](crates/twenty-worker) | Runs the shared HTTP router and storage plugins on Cloudflare Workers or self-hosted `workerd` over R2 and `ArtifactDO`. |
| [blocks](blocks) | Optional browser building blocks and W3C DTCG themes (`shared`, `icons`, `multiplayer`, `triggers`, `chat`, `table`, `switcher`, `dock`, `themes`, `theme-*`). |
| [site](site) | Landing page and documentation ([site/](site/)). |
| [deploy](deploy) | Templates for Cloudflare Workers, `workerd`, and Docker. |
| [skills](skills) | Agent authoring skills for building `twenty.sh` apps. |
| [xtask](xtask) | Workspace checks (`cargo xtask check`, `cargo xtask boundaries`). |

## Verification

```bash
cargo xtask check
```

Runs `rustfmt`, `clippy -D warnings` (native and `wasm32-unknown-unknown`), all workspace tests, and crate boundary checks (`#![forbid(unsafe_code)]`).

## License

Copyright (c) 2026 Sawyer Cutler.

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
