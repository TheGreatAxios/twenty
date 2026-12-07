---
name: twenty-app
description: Author, structure, theme, and verify static mini-apps for twenty.sh using editorial restraint, modular Web Components, W3C DTCG tokens, capability grants, and a dual-viewport Chrome screenshot loop.
---

# Authoring twenty.sh apps

Use this workflow when building or updating a `twenty.sh` static app. Every app runs on its own subdomain origin (`<slug>.twenty.sh`) with strict CSP headers and explicit capability grants.

## 1. Two-sentence concept and editorial restraint

Before writing CSS or layout code, write a two-sentence concept that names the real place or craft metaphor of the app. Never write "a clean modern dashboard."

Cut 80% of what you first want to show:

- Give each viewport one clear focal hero instead of five competing widgets above the fold.
- Follow 90/10 neutral restraint. Use a neutral canvas, surface, and ink with one accent. Start in light mode unless the product requires dark.
- Prefer open hierarchy over boxed cards. Use generous whitespace and hairline rules instead of wrapping every section in identical cards.
- Show human-readable labels only. Never display HTML tag names (`<twenty-chat />`), CSS token specs (`r:2px`, `b:1.5px`, `stroke:1.85`), or slugs. Never show runtime strings (`SQLite`, `guest`, `grants=[...]`, `zero backend`) or unneeded helper hints.
- Build custom controls and a deliberate `390px` mobile layout with comfortable touch targets.
- Skip decorative colored dots on headings, tabs, or badges. Use typography, spacing, borders, and crisp icons instead.

## 2. Plan every flow before writing code

Write a short state and flow table before creating HTML, CSS, or JavaScript files.

| Flow | Required behavior |
| --- | --- |
| Entry | Initial load, default selection, and capability check (`await twenty.capabilities()`). |
| Happy path | Primary create, edit, filter, and delete actions with immediate feedback. |
| Keyboard | Focus order, `Cmd+K` or `Ctrl+K` switcher, `ArrowUp`, `ArrowDown`, `Enter`, and `Escape`. |
| Empty states | Distinct zero-data state and zero-match search state with a clear reset action. |
| Error and undo | Inline error recovery without losing input, plus undo for destructive actions. |
| Reload | Restore state from `twenty.db` or `localStorage` after a hard reload. |
| Multi-tab sync | Sync live state and theme updates across open tabs via `BroadcastChannel` or `storage`. |

## 3. Modular Web Components and surgical DOM updates

Split each app into focused ES modules and push the directory with `twenty push ./my-app`:

```text
my-app/
  index.html  index.js  tokens.css  store.js  icons.js  dtcg.js
  tokens/     desert.tokens.json  obsidian.tokens.json
  components/ app-shell.js
```

Keep updates surgical:

- Patch only the text nodes, attributes, classes, or rows that changed.
- Do not replace `innerHTML` on a parent container during typing, filtering, selection, or hover updates.
- Preserve active focus, text selection, scroll position, and running CSS transitions across every state update.
- Keep each custom element focused on one job and load dependencies through ES module imports.

## 4. Extensible W3C Design Tokens (DTCG)

Never hardcode theme names, palettes, or radii inside component styles. Define each theme as a W3C DTCG document (`*.tokens.json`) with `$value`, `$type`, `$description`, and `$extensions["sh.twenty.theme"]`:

```json
{
  "$description": "Desert Paper theme in W3C DTCG format.",
  "$extensions": {
    "sh.twenty.theme": { "id": "desert", "name": "Desert Paper", "shortName": "Desert", "colorScheme": "light" }
  },
  "color": {
    "$type": "color",
    "surface": { "canvas": { "$value": "#f4f1ea", "$description": "Page canvas" } },
    "ink": { "primary": { "$value": "#161513", "$description": "Primary text" } }
  },
  "radius": { "$type": "dimension", "md": { "$value": "8px" } },
  "border": { "width": { "$type": "dimension", "$value": "1px" } },
  "elevation": {
    "shadow": { "sm": { "$type": "shadow", "$value": "0 1px 2px rgba(0, 0, 0, 0.08)" } },
    "bevel": { "$value": "inset 0 1px 0 rgba(255, 255, 255, 0.6)" },
    "grainOpacity": { "$value": "0.03" }
  },
  "typography": {
    "display": { "family": { "$type": "fontFamily", "$value": ["Georgia", "serif"] } },
    "body": { "family": { "$type": "fontFamily", "$value": ["system-ui", "sans-serif"] } },
    "mono": { "family": { "$type": "fontFamily", "$value": ["ui-monospace", "monospace"] } }
  },
  "icon": { "strokeWidth": { "$value": "1.6" }, "linecap": { "$value": "round" }, "linejoin": { "$value": "round" } }
}
```

Compile DTCG documents to CSS variables with `compileDtcgToCssVars` and register them through `themeRegistry` (`loadUrl`, `loadFromApp`, `register`). Consume only semantic CSS variables in components (`--bg`, `--surface`, `--ink`, `--line`, `--accent`, `--r-md`, `--border-w`, `--icon-stroke`).

## 5. Capabilities, composable providers, and strict CSP

Check `await twenty.capabilities()` at runtime for flat top-level keys (`caps.db`, `caps.fs`, `caps.id`, `caps.apps`, `caps.self`, `caps.invites`). Hide or disable any feature whose grant is missing.

For production magic-link delivery, configure the generic webhook mailer with `TWENTY_MAILER_URL`, `TWENTY_MAILER_TOKEN`, and `TWENTY_MAILER_FROM` (it POSTs `{ from, to, subject, text }` with `Authorization: Bearer <token>` to any mail webhook; when unset in dev, magic links print to `stderr`).

Scope `db` access with per-collection policies (`collections`), `token_collections`, and `prefix` queries instead of trusting browser callers:

- `read_write` (default): any caller can read, write, overwrite, and delete.
- `public_read`: anyone can read; only the owner session or `Authorization: Bearer <TWENTY_TOKEN>` can write or delete (`403` for browsers).
- `append_only`: visitors can insert new keys; reads, overwrites, and deletes stay owner-only unless linked via `token_collections`.
- `public_append`: anyone can read and insert new keys; overwrites and deletes stay owner-only.
- `token_owned`: anyone can read and insert a new key, which returns a `write_token` required for non-owner overwrites or deletes. Link a child `append_only` collection in `token_collections` (for example `{"votes":"rooms"}`) so holders of a room `write_token` can call `twenty.db.list({ collection: "votes", prefix: "<room_key>.", write_token })`.

Wire external Cloudflare Workers, Bun servers, or cron scripts without adding vendor plugins to `twenty`:

1. Grant a `public_read` collection (such as `entitlements`) on `twenty push`: `--grant 'db={"collections":{"entitlements":"public_read"}}'`.
2. In the external Worker, verify webhooks (for example Stripe) or run private logic, then `POST https://<slug>.<domain>/_plugins/db/put` with `Authorization: Bearer <TWENTY_TOKEN>` and `Content-Type: application/json`.
3. In the static browser app, call `window.twenty.db.get({ collection: "entitlements", key })`; browsers read verified state and cannot forge writes (`403`).

Export structured collections with JSON Schema in the `db` grant so sibling apps can read them via `twenty.apps`:

```sh
twenty push ./roadmap --slug roadmap \
  --grant 'db={"exports":{"milestones":{"schema":{"type":"object","properties":{"title":{"type":"string"},"status":{"type":"string"}},"required":["title"]}}}}'
```

```js
const { items } = await window.twenty.apps.get({ slug: "roadmap", collection: "milestones" });
const status = await window.twenty.apps.get({ slug: "roadmap", collection: "milestones", key: "q2-launch", path: "status" });
```

Treat composer triggers (`@`, `#`, `/`) as optional slotted provider Web Components implementing `trigger`, `label`, `isAvailable(capabilities)`, `query(text, context)`, `renderItem(item)`, and `onSelect(item, host)`:

```html
<twenty-chat room="craft" topic="Design and craft">
  <twenty-mention-provider slot="providers"></twenty-mention-provider>
  <twenty-page-provider slot="providers"></twenty-page-provider>
  <twenty-command-provider slot="providers"></twenty-command-provider>
</twenty-chat>
```

Strict CSP and DOM hygiene:

- Serve all scripts, CSS, and token files from the pushed directory. Never load external CDN assets or web fonts that violate `GRANTED_CSP`. Use local or system font stacks.
- Set both `id` and `name` attributes on every form input, select, and textarea.
- Include an inline SVG data-URI favicon in `<head>` so `/favicon.ico` never returns `404`:

```html
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23f4efe6'/%3E%3Ccircle cx='16' cy='16' r='7' fill='%23b85a3a'/%3E%3C/svg%3E" />
```

## 6. Mandatory 1280x800 desktop and 390x844 phone audit loop

Before presenting any `twenty.sh` app, verify runtime health in live Chrome against the served origin:

1. Zero console errors, zero uncaught promise rejections, and zero CSP violations.
2. 100% `200` network responses for all documents, modules, tokens, and assets (no `404` on `/favicon.ico`).
3. Created and edited data survives a hard reload.
4. Every popover, menu, and trigger list stays anchored inside the viewport near all four edges.
5. Keyboard navigation (`Cmd+K` / `⌘K`, `ArrowUp`, `ArrowDown`, `Enter`, `Escape`) keeps visible focus rings and never loses focus.

Then run the dual-viewport visual screenshot loop:

1. Capture real browser screenshots at `1280x800` (desktop) and `390x844` (phone) across loaded DTCG themes.
2. Describe what each screenshot shows before judging it.
3. Audit for clipped or wrapped labels, excess color, above-the-fold clutter, awkward controls, technical jargon leaks, and mobile crowding.
4. Fix the 3 worst visual defects and re-capture both viewports.
5. Repeat until both desktop and phone views look clean and intentional.
