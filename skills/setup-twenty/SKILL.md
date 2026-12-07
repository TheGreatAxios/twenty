---
name: setup-twenty
description: Install twenty, run a local workerd server via twenty dev, and deploy twenty to Cloudflare Workers or self-hosted workerd Docker with webhook magic-link mail.
---

# Setup twenty

Use this skill to install `twenty`, run a local `workerd` instance with `twenty dev`, or deploy `twenty` to Cloudflare Workers or self-hosted `workerd` Docker. Every environment runs the same `crates/twenty-worker` bundle over R2 (`ARTIFACTS`) and `ArtifactDO` Durable Objects.

## 1. Install the CLI

Install the `twenty` binary with Cargo:

```bash
cargo install twenty-cli
```

Verify the installation with `twenty --help`.

## 2. Run locally with `twenty dev`

Start a local `workerd` server via `wrangler dev` with persisted R2 and `ArtifactDO` storage:

```bash
twenty dev \
  --persist-to ./.twenty-data \
  --token dev-token \
  --signing-secret dev-signing-secret
```

By default, `twenty dev` binds `http://127.0.0.1:8787`, reads `deploy/cloudflare/wrangler.toml`, and persists R2 blobs and `ArtifactDO` state under `./.twenty-data`.

Key flags and environment variables for `twenty dev`:

- `--port` / `TWENTY_PORT`: Local HTTP port (default `8787`).
- `--config` / `TWENTY_WRANGLER_CONFIG`: Path to the Wrangler config file (default `deploy/cloudflare/wrangler.toml`).
- `--persist-to` / `TWENTY_PERSIST_TO`: Local directory for emulated R2 blobs and `ArtifactDO` state (default `./.twenty-data`).
- `--token` / `TWENTY_TOKEN`: Bearer publish token.
- `--signing-secret` / `TWENTY_SIGNING_SECRET`: HMAC signing secret for signed links and session cookies.
- `--admin` / `TWENTY_ADMINS`: Comma-separated or repeatable admin email addresses for the `invites` plugin.

## 3. Deploy to Cloudflare Workers

The Cloudflare Worker template lives in `deploy/cloudflare/wrangler.toml`. It builds `crates/twenty-worker` with `worker-build --release` and binds:

- R2 bucket `twenty-artifacts` to `ARTIFACTS`.
- Durable Object class `ArtifactDO` to `ARTIFACT_DO`.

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

## 4. Self-host with `workerd` Docker

`deploy/workerd/` provides `Dockerfile` and `config.capnp` to run `crates/twenty-worker` inside a self-hosted `workerd` container. It mounts local disk directories `/data/r2` and `/data/do` for `ARTIFACTS` and `ArtifactDO`, and reads `TWENTY_BASE_DOMAIN`, `TWENTY_TOKEN`, `TWENTY_SIGNING_SECRET`, and optional `TWENTY_DOMAIN_ALLOW_SECRET` from the environment.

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

Place a TLS-terminating reverse proxy (such as Caddy or Nginx) in front of port `8787` and route `*.<domain>` to the container.

## 5. Configure magic-link email delivery

For production magic-link login, set the three webhook mailer variables in your Worker environment:

- `TWENTY_MAILER_URL`: HTTPS endpoint that accepts mail delivery requests.
- `TWENTY_MAILER_TOKEN`: Bearer token sent in `Authorization: Bearer <token>`.
- `TWENTY_MAILER_FROM`: Sender email address.

When a user requests a magic link, `twenty` sends a JSON `POST` to `TWENTY_MAILER_URL` with `{ "from", "to", "subject", "text" }`. When `TWENTY_MAILER_URL` is unset in local development, `twenty` prints magic links to `stderr`.
