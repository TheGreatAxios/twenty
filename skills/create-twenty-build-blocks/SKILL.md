---
name: create-twenty-build-blocks
description: Author reusable Web Components and W3C Design Tokens themes, publish them to a twenty slug, allow their origin in security-headers, and import them into apps.
---

# Create twenty building blocks

Use this skill to author reusable Web Components and W3C Design Tokens (`tokens.json`) themes, publish them to their own `twenty` slug, and import them across apps.

Browse `blocks/` in this repository for working starter examples: `shared`, `icons`, `multiplayer`, `triggers`, `chat`, `table`, `switcher`, `dock`, `themes`, `theme-desert`, `theme-klein`, and `theme-obsidian`.

## 1. Author reusable Web Components

Write each block as a focused ES module custom element with zero build step:

- Give each element one clear job and register it once with `customElements.define`.
- Consume semantic CSS custom properties (`--bg`, `--surface`, `--ink`, `--line`, `--accent`, `--r-md`, `--border-w`, `--icon-stroke`) instead of hardcoding colors or radii.
- Keep DOM updates surgical. Patch changed text nodes, attributes, or rows instead of replacing `innerHTML` on parent containers during typing or selection.
- Support composition with slots when extending behavior (for example, slotted provider elements inside a composer).

Minimal component structure:

```js
class KitBadge extends HTMLElement {
  connectedCallback() {
    if (this._ready) return;
    this._ready = true;
    const span = document.createElement("span");
    span.className = "kit-badge";
    span.textContent = this.getAttribute("label") || "";
    this.replaceChildren(span);
  }
}

if (!customElements.get("kit-badge")) {
  customElements.define("kit-badge", KitBadge);
}
```

## 2. Author W3C Design Tokens (`tokens.json`) themes

Define each theme as a W3C DTCG JSON file (`tokens.json`) with `$value`, `$type`, `$description`, and `$extensions["sh.twenty.theme"]`:

```json
{
  "$description": "Desert Paper theme in W3C DTCG format.",
  "$extensions": {
    "sh.twenty.theme": {
      "id": "desert",
      "name": "Desert Paper",
      "shortName": "Desert",
      "colorScheme": "light"
    }
  },
  "color": {
    "$type": "color",
    "surface": { "canvas": { "$value": "#f4f1ea", "$description": "Page canvas" } },
    "ink": { "primary": { "$value": "#161513", "$description": "Primary text" } }
  },
  "radius": { "$type": "dimension", "md": { "$value": "8px" } },
  "border": { "width": { "$type": "dimension", "$value": "1px" } },
  "typography": {
    "display": { "family": { "$type": "fontFamily", "$value": ["Georgia", "serif"] } },
    "body": { "family": { "$type": "fontFamily", "$value": ["system-ui", "sans-serif"] } },
    "mono": { "family": { "$type": "fontFamily", "$value": ["ui-monospace", "monospace"] } }
  },
  "icon": {
    "strokeWidth": { "$value": "1.6" },
    "linecap": { "$value": "round" },
    "linejoin": { "$value": "round" }
  }
}
```

Compile DTCG documents to CSS custom properties with `compileDtcgToCssVars` and register them with `themeRegistry` from `blocks/themes/dtcg.js`.

## 3. Publish blocks and themes to their own slug

Push the block library or theme directory as a `--public` artifact so consuming apps can fetch modules and JSON across origins:

```bash
twenty push ./my-blocks \
  --slug my-blocks \
  --public \
  --grant 'security-headers={"cache_max_age":3600}'
```

Public artifacts automatically emit `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`.

Publish standalone themes to their own slug (for example `theme-desert/tokens.json` pushed with `--slug theme-desert --public`) so apps can load or swap themes without redeploying the app.

## 4. Allow the block origin in consuming apps

Strict CSP blocks cross-origin scripts, stylesheets, and fetches by default. Allow your block and theme origins when pushing any consuming app:

```bash
twenty push ./my-app \
  --slug my-app \
  --public \
  --grant 'db={}' \
  --grant 'security-headers={"origins":["https://my-blocks.example.com","https://theme-desert.example.com"]}'
```

For local development against `twenty serve`, allow `http://my-blocks.localhost:8787`.

## 5. Import blocks and themes into an app

Import Web Components directly by their published module URL and load themes through `themeRegistry`:

```html
<link rel="stylesheet" href="https://my-blocks.example.com/themes/tokens.css" />
<script src="/client/twenty.js"></script>
<script type="module">
  import "https://my-blocks.example.com/index.js";
  import { themeRegistry } from "https://my-blocks.example.com/themes/dtcg.js";

  await themeRegistry.loadUrl("https://theme-desert.example.com/tokens.json");
  themeRegistry.apply("desert");
</script>
```

Keep block imports pinned to explicit origins you control. Never list wildcard origins in `security-headers`.
