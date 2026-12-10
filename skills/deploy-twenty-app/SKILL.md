---
name: deploy-twenty-app
description: Publish static files or directories with twenty push, configure visibility, capability grants, security-headers policies, and bind custom domains with twenty domain.
---

# Deploy a twenty app

Use this skill to publish single HTML files or static build directories to a `twenty` server, configure visibility and grants, tune `security-headers`, and bind custom domains.

## 1. Publish files or directories with `twenty push`

Pass a single file (uploaded as `index.html`) or a directory path to `twenty push`:

```bash
twenty push ./dist \
  --server https://share.example.com \
  --token "$TWENTY_TOKEN" \
  --slug my-app \
  --public
```

Set `TWENTY_SERVER` and `TWENTY_TOKEN` in your shell to omit `--server` and `--token` on repeated pushes.

Common `twenty push` flags:

- `--slug <name>`: Explicit artifact slug. Defaults to a sanitized version of the file or directory name.
- `--private` (default): Requires owner authentication to view.
- `--public`: Open to any visitor and emits public CORS headers (`Access-Control-Allow-Origin: *`, `Cross-Origin-Resource-Policy: cross-origin`).
- `--signed <seconds>`: Generates a time-limited HMAC-signed URL valid for `<seconds>` (positive integer).
- `--grant <plugin=json>`: Repeatable capability grant flag.
- `--json`: Prints the full JSON publish response to stdout instead of only the live URL.

## 2. Follow the `--grant` replacement rule

Every `twenty push` replaces the entire grant map on the artifact. Grants are never merged with the previous deploy.

Always pass every required `--grant` flag on every push:

```bash
twenty push ./my-app \
  --slug my-app \
  --public \
  --grant 'db={"collections":{"notes":"public_append"},"max_rows":500}' \
  --grant 'id={}' \
  --grant 'security-headers={"indexable":true}'
```

Omitting a `--grant` flag on a later push revokes that capability immediately.

## 3. Configure `security-headers`

Every artifact receives strict security headers by default (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, `frame-ancestors 'none'`, and strict CSP).

Customize response headers with `--grant 'security-headers={...}'`. Supported policy fields:

- `indexable` (`boolean`, default `false`): When `true`, omits `X-Robots-Tag: noindex` so search engines can index the page.
- `origins` (`string[]`, optional): Allowlisted `https://` or `http://localhost` origins (no paths, wildcards, or query strings). Appended to `script-src`, `style-src`, and `connect-src`.
- `frame_ancestors` (`string[]`, optional): Allowlisted `https://` or `http://localhost` origins permitted to embed the app in an iframe. Replaces `frame-ancestors 'none'` with `frame-ancestors 'self' <origins>`.
- `cache_max_age` (`integer`, `0` to `31536000`, optional, public artifacts only): Sets `Cache-Control`. `0` emits `no-store`. Values below `86400` emit `public, max-age=<n>`. Values `86400` or higher emit `public, max-age=<n>, immutable`.
- `unsafe_eval` (`boolean`, default `false`): When `true`, appends `'unsafe-eval'` to `script-src`.

Example combining options:

```bash
twenty push ./docs \
  --slug docs \
  --public \
  --grant 'security-headers={"indexable":true,"origins":["https://kit.example.com"],"frame_ancestors":["https://app.example.com"],"cache_max_age":3600,"unsafe_eval":false}'
```

## 4. Bind and verify custom domains

Use `twenty domain` to attach a custom hostname to an existing artifact slug with DNS TXT ownership verification.

1. Request the domain binding:

```bash
twenty domain add my-app docs.example.com
```

The command prints the required DNS TXT host and verification value.

2. Add the TXT record and a CNAME or A/AAAA record pointing `docs.example.com` to your `twenty` host at your DNS provider.
3. Verify DNS ownership:

```bash
twenty domain verify docs.example.com
```

4. Inspect or remove bindings as needed:

```bash
twenty domain list my-app
twenty domain remove docs.example.com
```

## 5. Production hosting, email, and client isolation

- **Zero-cost Cloudflare Free SSL:** Configure `TWENTY_ROOT_HOST` (such as `portal.example.com`) alongside `TWENTY_BASE_DOMAIN` (`example.com`) with a proxied wildcard DNS record (`* AAAA 100::`) so root and first-level `<slug>.example.com` hosts stay covered by `$0/mo` Cloudflare Free Universal SSL.
- **Transactional email via Resend:** Wire `WorkerWebhookMailer` with `TWENTY_MAILER_URL=https://api.resend.com/emails`, `TWENTY_MAILER_TOKEN`, and `TWENTY_MAILER_FROM` for magic links and invites.
- **Per-client scope isolation:** Restrict client accounts using `MemberRecord.scopes` so each invited client can open only their assigned slugs and receives `403 Forbidden` across other private spaces.
