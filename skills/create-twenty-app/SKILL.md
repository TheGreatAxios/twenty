---
name: create-twenty-app
description: Build static web apps for twenty using /client/twenty.js, runtime capability grants (db, fs, id, invites, apps, self), and external Worker write hooks.
---

# Create a twenty app

Use this skill to build a static HTML, CSS, and JavaScript app that runs on `twenty`. Every app runs on its own subdomain origin (`<slug>.<domain>`) under strict CSP headers with opt-in capability grants.

## 1. Load the client SDK and check capabilities

Include `/client/twenty.js` before your ES module entry script:

```html
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>My App</title>
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23f4efe6'/%3E%3Ccircle cx='16' cy='16' r='7' fill='%23b85a3a'/%3E%3C/svg%3E" />
  </head>
  <body>
    <main id="app"></main>
    <script src="/client/twenty.js"></script>
    <script type="module" src="./index.js"></script>
  </body>
</html>
```

Inspect active grants at startup with `await window.twenty.capabilities()`. The returned object exposes flat top-level keys (`db`, `fs`, `id`, `apps`, `self`, `invites`). Hide or disable features whose key is absent.

```js
const caps = await window.twenty.capabilities();
if (caps.db) {
  const { items } = await window.twenty.db.list({ collection: "notes" });
}
```

## 2. Store structured data with `twenty.db`

`twenty.db` stores slug-scoped JSON documents by `collection` and `key` (ASCII letters, digits, `-`, `_`, `.`, up to 64 characters, no `..`).

Available methods:

- `await window.twenty.db.put({ collection, key, value, write_token? })`
- `await window.twenty.db.get({ collection, key, write_token? })`
- `await window.twenty.db.list({ collection, prefix?, write_token? })`
- `await window.twenty.db.delete({ collection, key, write_token? })`

Configure per-collection access modes in the `db` grant under `collections`:

- `read_write` (default): Any caller can read, write, overwrite, and delete.
- `public_read`: Any caller can read; only the owner session or `Authorization: Bearer <TWENTY_TOKEN>` can write or delete (`403` for browsers).
- `append_only`: Visitors can insert new keys; reads, overwrites, and deletes stay owner-only unless linked via `token_collections`.
- `public_append`: Any caller can read and insert new keys; overwrites and deletes stay owner-only.
- `token_owned`: Any caller can read and insert a new key. Insert returns a `write_token` that non-owners must pass to overwrite or delete that key.

Link child `append_only` collections to a `token_owned` parent collection with `token_collections` (for example `{"votes": "rooms"}`). Name child keys `<room_key>.<vote_id>` so holders of the room `write_token` can list or read child rows:

```js
const { items } = await window.twenty.db.list({
  collection: "votes",
  prefix: `${roomKey}.`,
  write_token: roomWriteToken,
});
```

You can also cap total rows with `max_rows` and export collections with JSON Schema under `exports`.

## 3. Use `fs`, `id`, `invites`, `apps`, and `self`

### `twenty.fs` (uploads)

Store binary or text files under the app upload prefix (default 10 MB cap per upload, configurable with `max_mb`):

- `await window.twenty.fs.put({ path, content_type?, data })` or `{ path, content_type?, data_base64 }`
- `await window.twenty.fs.get({ path })` -> `{ path, content_type, size_bytes, data_base64, data }`
- `await window.twenty.fs.delete({ path })` -> `{ deleted }`

### `twenty.id` (caller identity)

Read the authenticated session or principal:

- `await window.twenty.id.me()` -> `{ authenticated, id }`

### `twenty.invites` (admin allowlist)

Admin-only plugin for managing the permanent member email allowlist (both caller and artifact owner must be configured in `TWENTY_ADMINS`):

- `await window.twenty.invites.list()` -> `{ members }`
- `await window.twenty.invites.add({ email, role?, scopes? })`
- `await window.twenty.invites.remove({ email })`

### `twenty.apps` (cross-app reads)

Discover visible apps and read collections exported in their `db` grant (`exports`):

- `await window.twenty.apps.list()` -> `{ apps }`
- `await window.twenty.apps.get({ slug, collection, prefix? })` -> `{ slug, collection, schema, items }`
- `await window.twenty.apps.get({ slug, collection, key, path? })` -> `{ found, slug, collection, key, path, value, schema }`

Restrict target apps with `--grant 'apps={"slugs":["roadmap"]}'` or allow all visible apps with `--grant 'apps={}'`.

Export a collection from a producer app with JSON Schema:

```bash
twenty push ./roadmap --slug roadmap --public \
  --grant 'db={"exports":{"milestones":{"schema":{"type":"object","properties":{"title":{"type":"string"},"status":{"type":"string"}},"required":["title"]}}}}'
```

### `twenty.self` (versioned self-editing)

Read and update the live `index.html` of the app with immutable version snapshots (up to 2 MB, must contain `<html` or `<!doctype` and `</html>`):

- `await window.twenty.self.read()` -> `{ html, content_type, size_bytes }`
- `await window.twenty.self.write({ html })` -> `{ ok, version, size_bytes }`
- `await window.twenty.self.versions()` -> `{ versions }`
- `await window.twenty.self.rollback({ version })` -> `{ ok, restored_version, size_bytes }`

By default only the owner session or an agent token can call `twenty.self`. Pass `--grant 'self={"public_write":true}'` to allow anonymous visitors to edit and roll back the app.

## 4. Wire external Workers or backend jobs

Keep secrets and webhook verification outside `twenty` by writing from an external Cloudflare Worker, server, or cron job:

1. Push the app with a `public_read` collection:

```bash
twenty push ./app --slug billing --public \
  --grant 'db={"collections":{"entitlements":"public_read"}}'
```

2. From the external Worker, verify the upstream webhook or run private logic, then write to the app database with `TWENTY_TOKEN`:

```js
await fetch("https://billing.example.com/_plugins/db/put", {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${env.TWENTY_TOKEN}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    collection: "entitlements",
    key: userId,
    value: { plan: "pro", updatedAt: Date.now() },
  }),
});
```

3. In the browser app, call `window.twenty.db.get({ collection: "entitlements", key: userId })`. Browsers read the verified record and receive `403` on write attempts.

## 5. Follow strict CSP, signed-link, and DOM hygiene

- Serve all scripts, stylesheets, and data assets from the pushed folder. Use local or system font stacks instead of external CDNs unless you allow those origins in `security-headers`.
- Include an inline SVG data-URI favicon in `<head>` so `/favicon.ico` never returns `404` (or `401` on signed links).
- On `--signed` apps, hydrate subresources with `img[data-src]`, iframe `src`, and `/client/twenty.js` forwarding `location.search`. Never set a static `src=` on signed images, or the browser triggers unsigned `401` requests before hydration.
- Pass a single options object to every `window.twenty.db` call (`{ collection, key, value }` for `put`, `{ collection, prefix }` for `list`), and declare both access modes and exported schemas in one JSON payload with `--grant 'db={"collections":...,"exports":...}'`.
- Same-origin multi-option iframe hubs require `frame-ancestors 'self'` (via `--grant 'security-headers={"frame_ancestors":["https://<slug>.<domain>"]}'` or same-origin hosting).
- Set both `id` and `name` on every form input, select, and textarea.
- Patch only changed text nodes, attributes, or rows during typing or filtering so focus and scroll position remain intact.
