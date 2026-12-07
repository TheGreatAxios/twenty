# twenty.sh

AI-ready scratchpad. Inspired by Quick from Shopify.

## Quickstart

Install the CLI and start a local `workerd` server via `wrangler dev`:

```bash
cargo install twenty-cli

twenty dev \
  --persist-to ./.twenty-data \
  --token dev-token \
  --signing-secret dev-signing-secret
```

Push any HTML file or static build folder:

```bash
twenty push ./index.html \
  --server http://127.0.0.1:8787 \
  --token dev-token \
  --slug my-app \
  --public \
  --grant db={}
```

Bind a custom domain with DNS TXT proof:

```bash
twenty domain add my-app docs.example.com --token dev-token
twenty domain verify docs.example.com --token dev-token
```

Run `twenty dev --help`, `twenty push --help`, or `twenty domain --help` for all flags and environment variables.

## One Runtime Everywhere (`workerd`)

Every environment runs the exact same `crates/twenty-worker` bundle over R2 (`ARTIFACTS`) and `ArtifactDO` Durable Objects:

- **Local development (`twenty dev`)**: Launches `crates/twenty-worker` locally on `workerd` via `wrangler dev` with persisted local R2 and `ArtifactDO` state.
- **Self-hosted Docker (`deploy/workerd/`)**: Runs the `twenty-worker` bundle inside a `workerd` container on any VPS with `/data/r2` and `/data/do`.
- **Cloudflare Workers (`deploy/cloudflare/`)**: Runs the same `twenty-worker` bundle at the edge on Cloudflare R2 and `ArtifactDO`.

Every app starts isolated with strict security headers and zero server access. Opt into capabilities per app with `--grant`: `id`, `db` (`append_only`, `max_rows`, `exports`), `fs`, `apps`, `self`, `invites`, and `security-headers` (`indexable`, `origins`, `frame_ancestors`, `cache_max_age`).

## Repository Layout

| Path | Role |
| --- | --- |
| [crates/twenty-core](crates/twenty-core) | Pure runtime-agnostic protocol, traits (`BlobStore`, `MetaStore`, `KvStore`, `Plugin`), `Twenty` engine, blob-backed stores, capability plugins (`id`, `db`, `fs`, `apps`, `self`, `invites`), security headers, and shared Axum HTTP router (native + `wasm32-unknown-unknown`). |
| [crates/twenty-cli](crates/twenty-cli) | Thin `twenty` CLI (`dev`, `push`, `domain`) for local `workerd` development via `wrangler dev`, artifact publishing, and custom domain management. |
| [crates/twenty-worker](crates/twenty-worker) | Runs the shared HTTP router and storage plugins on Cloudflare Workers and self-hosted `workerd` over R2 and `ArtifactDO`. |
| [blocks](blocks) | Optional browser building blocks and W3C DTCG themes (`shared`, `icons`, `multiplayer`, `triggers`, `chat`, `table`, `switcher`, `dock`, `themes`, `theme-*`). |
| [site](site) | Landing page and documentation ([site/](site/)). |
| [deploy](deploy) | Templates for Cloudflare Workers (`deploy/cloudflare/`) and self-hosted `workerd` Docker (`deploy/workerd/`). |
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
