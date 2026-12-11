# twenty.sh

Self-hosted static site and micro-app host built on `workerd`. Inspired by Quick from Shopify.

## Quick Start

Install the CLI with Homebrew or Cargo, then start a local `workerd` server:

```bash
brew install TheGreatAxios/tap/twenty
# or
cargo install twenty-cli

twenty dev \
  --persist-to ./.twenty-data \
  --token dev-token \
  --signing-secret dev-signing-secret
```

Sign in to a remote server with browser OAuth PKCE, or pass `--token`:

```bash
twenty login https://portal.example.com
twenty whoami
```

Push a single HTML file or a static build directory:

```bash
twenty push ./index.html \
  --slug my-app \
  --public \
  --grant db={}
```

## CLI Commands

Every command reads stored credentials from `twenty login`. Override the target host or token with `--server` (`TWENTY_SERVER`) and `--token` (`TWENTY_TOKEN`).

### Authentication

- `twenty login <url> [--no-browser]`: Open a browser PKCE OAuth flow and save an API token in `~/.config/twenty/credentials.json` (`0600`).
- `twenty logout [--server <url>]`: Remove stored credentials for a server.
- `twenty whoami`: Show the authenticated principal and active scopes.

### Artifacts

- `twenty push <path> [--slug <slug>] [--public | --private | --signed <seconds>] [--grant <plugin=json>]`: Upload a file or directory.
- `twenty list`: List artifacts visible to the current account.
- `twenty delete <slug>`: Delete an artifact and its plugin data.
- `twenty sign <slug> [--ttl <duration>]`: Mint a signed share link (for example, `--ttl 7d` or `--ttl 24h`).

### API Tokens

- `twenty token create --name <label> [--scopes <list>] [--expires-days <days>]`: Mint a revocable API token.
- `twenty token list`: List API tokens.
- `twenty token revoke <id>`: Revoke a token by id.

### Plugin Database

- `twenty db list <slug> <collection>`: List items in a collection.
- `twenty db get <slug> <collection> <key>`: Read one item by key.
- `twenty db put <slug> <collection> <key> <json-or-@file>`: Write inline JSON or read a JSON file up to 2 MiB with `@path/to/file.json`.
- `twenty db delete <slug> <collection> <key>`: Delete one item by key.

### Custom Domains

- `twenty domain add <slug> <domain>`: Request a custom domain binding and print the DNS TXT record.
- `twenty domain verify <domain>`: Verify the DNS TXT record.
- `twenty domain list <slug>`: List custom domain bindings for an artifact.
- `twenty domain remove <domain>`: Remove a custom domain binding.

### Machine-Readable Output (`squelch`)

Every subcommand supports structured output flags:

- `--json`: Emit pretty-printed JSON.
- `--format <toon|json|yaml|md|jsonl>`: Select an explicit output format.
- `--llms`: Print a compact CLI reference for agents.
- `--schema`: Print the JSON schema for CLI commands.

## One Runtime Everywhere (`workerd`)

Every environment runs the same `crates/twenty-worker` bundle over R2 (`ARTIFACTS`) and `ArtifactDO` Durable Objects:

- **Local development (`twenty dev`)**: Runs `crates/twenty-worker` locally on `workerd` through `wrangler dev` with persisted R2 and `ArtifactDO` state.
- **Self-hosted Docker (`deploy/workerd/`)**: Runs `crates/twenty-worker` in a `workerd` container on any VPS with `/data/r2` and `/data/do`.
- **Cloudflare Workers (`deploy/cloudflare/`)**: Runs `crates/twenty-worker` on Cloudflare R2 and `ArtifactDO`.

Set `TWENTY_ROOT_HOST` when the control plane runs on a subdomain of `TWENTY_BASE_DOMAIN` (for example, `TWENTY_BASE_DOMAIN=example.com` and `TWENTY_ROOT_HOST=portal.example.com`).

Each artifact starts isolated with strict security headers and zero server access. Opt into capabilities per artifact with `--grant`: `id`, `db` (`append_only`, `max_rows`, `exports`), `fs`, `apps`, `self`, `invites`, and `security-headers` (`indexable`, `origins`, `frame_ancestors`, `cache_max_age`).

## Repository Layout

| Path | Role |
| --- | --- |
| [crates/twenty-core](crates/twenty-core) | Pure runtime-agnostic protocol, storage traits, `Twenty` service, capability plugins, security headers, and shared Axum HTTP router (native and `wasm32-unknown-unknown`). |
| [crates/twenty-cli](crates/twenty-cli) | `twenty` CLI for local `workerd` development, OAuth login, publishing, tokens, plugin DB, and custom domains. |
| [crates/twenty-worker](crates/twenty-worker) | Cloudflare Workers and self-hosted `workerd` runtime over R2 and `ArtifactDO`. |
| [blocks](blocks) | Optional browser UI blocks and W3C DTCG themes. |
| [site](site) | Landing page and documentation. |
| [deploy](deploy) | Templates for Cloudflare Workers (`deploy/cloudflare/`) and self-hosted `workerd` Docker (`deploy/workerd/`). |
| [skills](skills) | Agent authoring skills for building `twenty.sh` apps. |
| [xtask](xtask) | Workspace verification runner (`cargo xtask check`). |

## Verification

```bash
cargo xtask check
```

This command runs `rustfmt`, `clippy -D warnings` (native workspace and `wasm32-unknown-unknown`), and all workspace tests.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
