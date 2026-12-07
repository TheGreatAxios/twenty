---
name: setup-twenty
description: Install twenty, run a local server, and deploy twenty to Cloudflare Workers, self-hosted workerd, or Docker with webhook magic-link mail.
---

# Setup twenty

Use this skill to install `twenty`, run a local instance, or deploy `twenty` to Cloudflare Workers, self-hosted `workerd`, or Docker.

## 1. Install the CLI

Install the `twenty` binary with Cargo:

```bash
cargo install twenty-cli
```

Or build and run the standalone server image from `deploy/docker`:

```bash
docker compose -f deploy/docker/docker-compose.yml up --build
```

Verify the installation with `twenty --help`.

## 2. Run locally

Start a local server with SQLite metadata and local blob storage:

```bash
twenty serve \
  --data-dir ./.twenty-data \
  --token dev-token \
  --signing-secret dev-signing-secret
```

Default flags bind `127.0.0.1:8787`, use `localhost` as `--base-domain`, and serve `http://127.0.0.1:8787` as `--base-url`.

Key environment variables and flags for `twenty serve`:

- `TWENTY_ADDR` / `--addr`: HTTP bind address (default `127.0.0.1:8787`).
- `TWENTY_BASE_DOMAIN` / `--base-domain`: Wildcard routing domain (default `localhost`).
- `TWENTY_BASE_URL` / `--base-url`: Public base URL for magic-link verification URLs.
- `TWENTY_DATA_DIR` / `--data-dir`: Directory for SQLite and local blobs (default `./.twenty-data`).
- `TWENTY_STORAGE` / `--storage`: `local` (default) or `s3` (requires `TWENTY_S3_ENDPOINT`, `TWENTY_S3_BUCKET`, `TWENTY_S3_ACCESS_KEY_ID`, `TWENTY_S3_SECRET_ACCESS_KEY`).
- `TWENTY_DB` / `--db`: `sqlite` (default) or `zero-db`.
- `TWENTY_TOKEN` / `--token`: Bearer publish token (or pass `--dev-token` in local development).
- `TWENTY_SIGNING_SECRET` / `--signing-secret`: Required HMAC secret for signed links and session cookies.
- `TWENTY_ADMINS` / `--admin`: Comma-separated or repeatable admin email addresses for the `invites` plugin.

## 3. Deploy to Cloudflare Workers

The Cloudflare Worker template lives in `deploy/cloudflare/wrangler.toml`. It builds `crates/twenty-worker` with `worker-build --release` and binds:

- R2 bucket `twenty-artifacts` to `ARTIFACTS`.
- SQLite-backed Durable Object class `ArtifactDO` to `ARTIFACT_DO`.

Deployment steps:

1. Create the R2 bucket:

```bash
wrangler r2 bucket create twenty-artifacts
```

2. Set `TWENTY_BASE_DOMAIN` in `deploy/cloudflare/wrangler.toml` to your apex or subdomain (for example `share.example.com`).
3. Store required Worker secrets:

```bash
wrangler secret put TWENTY_TOKEN --config deploy/cloudflare/wrangler.toml
wrangler secret put TWENTY_SIGNING_SECRET --config deploy/cloudflare/wrangler.toml
```

4. Deploy the Worker:

```bash
wrangler deploy --config deploy/cloudflare/wrangler.toml
```

5. Configure wildcard DNS (`*.<domain>` and `<domain>`) in Cloudflare and attach a custom route or Worker custom domain for `*.<domain>` so every `<slug>.<domain>` resolves to the Worker.

## 4. Deploy self-hosted workerd or Docker

### Self-hosted `workerd`

`deploy/workerd/` provides `Dockerfile` and `config.capnp` to run `crates/twenty-worker` on self-hosted `workerd`. It mounts local disk directories `/data/r2` and `/data/do` for `ARTIFACTS` and `ArtifactDO`, and reads `TWENTY_BASE_DOMAIN`, `TWENTY_TOKEN`, `TWENTY_SIGNING_SECRET`, and optional `TWENTY_DOMAIN_ALLOW_SECRET` from the environment.

```bash
docker build -f deploy/workerd/Dockerfile -t twenty-workerd .
docker run -p 8787:8787 \
  -v twenty_workerd_data:/data \
  -e TWENTY_BASE_DOMAIN=share.example.com \
  -e TWENTY_TOKEN=replace-me \
  -e TWENTY_SIGNING_SECRET=replace-me \
  -e TWENTY_DOMAIN_ALLOW_SECRET="" \
  twenty-workerd
```

### Self-hosted Docker (native binary)

`deploy/docker/docker-compose.yml` builds `deploy/docker/Dockerfile` and runs `twenty serve` on port `8787` with a persistent `/data` volume:

```bash
TWENTY_BASE_DOMAIN=share.example.com \
TWENTY_BASE_URL=https://share.example.com \
TWENTY_TOKEN=replace-me \
TWENTY_SIGNING_SECRET=replace-me \
docker compose -f deploy/docker/docker-compose.yml up -d --build
```

Place a TLS-terminating reverse proxy (such as Caddy or Nginx) in front of port `8787` and route `*.<domain>` to the container.

## 5. Configure magic-link email delivery

For production magic-link login, set the three webhook mailer variables:

- `TWENTY_MAILER_URL` (`--mailer-url`): HTTPS endpoint that accepts mail delivery requests.
- `TWENTY_MAILER_TOKEN` (`--mailer-token`): Bearer token sent in `Authorization: Bearer <token>`.
- `TWENTY_MAILER_FROM` (`--mailer-from`): Sender email address.

When a user requests a magic link, `twenty` sends a JSON `POST` to `TWENTY_MAILER_URL` with `{ "from", "to", "subject", "text" }`. When `TWENTY_MAILER_URL` is unset in local development, `twenty` prints magic links to `stderr`.
