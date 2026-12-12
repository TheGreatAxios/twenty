# twenty

Publish static sites and HTML artifacts to Cloudflare Workers with R2 assets, Durable Object SQLite state, PKCE OAuth login, scoped members, revocable API tokens, signed links, and per-slug JSON collections.

## Install

```sh
brew install TheGreatAxios/tap/twenty
```

## Quick Start

```sh
twenty dev
twenty login https://portal.example.com
twenty push ./dist --slug hello
twenty sign hello --ttl 30d
twenty db put hello notes welcome '{"ok":true}'
```

## Architecture

- `twenty-core`: Runtime-agnostic protocol and Axum router built on two traits (`AssetStore` and `StateStore`).
- `twenty-worker`: Cloudflare Worker storing static bytes in R2 and all structured state in Durable Object SQLite.
- `twenty-cli`: Command-line publisher and local `wrangler` dev runner.

Run `twenty --help` to list all commands and flags.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
