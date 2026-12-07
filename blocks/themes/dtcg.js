/**
 * twenty.sh Studio Kit: W3C DTCG Runtime Compiler & Theme Registry
 * Compiles standard W3C Design Tokens Community Group (.tokens.json) documents
 * into CSS custom properties with alias resolution and cross-tab sync.
 * Zero hardcoded theme names.
 */

import { THEME_KEY, readStorage, slugify, writeStorage } from "../shared/dom.js";

const ALIAS_EXACT_RE = /^\{([^{}]+)\}$/;
const ALIAS_INLINE_RE = /\{([^{}]+)\}/g;
const MAX_ALIAS_DEPTH = 16;

const TOKEN_VAR_MAP = Object.freeze([
  ["--bg", ["color.surface.canvas", "color.bg"]],
  ["--surface", ["color.surface.base", "color.surface.default"]],
  ["--surface-2", ["color.surface.subtle", "color.surface.elevated"]],
  ["--surface-hover", ["color.surface.hover"]],
  ["--ink", ["color.ink.primary", "color.ink.base"]],
  ["--ink-2", ["color.ink.secondary"]],
  ["--muted", ["color.ink.muted"]],
  ["--line", ["color.border.subtle", "color.border.base"]],
  ["--line-strong", ["color.border.strong"]],
  ["--accent", ["color.accent.base", "color.accent.primary"]],
  ["--accent-soft", ["color.accent.soft"]],
  ["--accent-ink", ["color.accent.ink"]],
  ["--ring", ["color.accent.ring", "color.border.focus"]],
  ["--shadow-sm", ["elevation.shadow.sm", "shadow.sm"]],
  ["--shadow-md", ["elevation.shadow.md", "shadow.md"]],
  ["--shadow-lg", ["elevation.shadow.lg", "shadow.lg"]],
  ["--bevel", ["elevation.bevel", "bevel"]],
  ["--grain-opacity", ["elevation.grainOpacity", "grainOpacity"]],
  ["--ok", ["color.status.ok"]],
  ["--ok-bg", ["color.status.okBg"]],
  ["--warn", ["color.status.warn"]],
  ["--warn-bg", ["color.status.warnBg"]],
  ["--info", ["color.status.info"]],
  ["--info-bg", ["color.status.infoBg"]],
  ["--danger", ["color.status.danger"]],
  ["--danger-bg", ["color.status.dangerBg"]],
  ["--r-sm", ["radius.sm"]],
  ["--r-md", ["radius.md"]],
  ["--r-lg", ["radius.lg"]],
  ["--r-xl", ["radius.xl"]],
  ["--r-pill", ["radius.pill"]],
  ["--border-w", ["border.width", "borderWidth"]],
  ["--display-font", ["typography.display.family", "typography.headingFamily"]],
  ["--display-weight", ["typography.display.weight", "typography.headingWeight"]],
  ["--display-tracking", ["typography.display.tracking", "typography.headingTracking"]],
  ["--sans", ["typography.body.family"]],
  ["--mono", ["typography.mono.family"]],
  ["--icon-stroke", ["icon.strokeWidth"]],
  ["--icon-cap", ["icon.linecap"]],
  ["--icon-join", ["icon.linejoin"]],
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function collectTokens(node, prefix, inheritedType, out) {
  if (!isPlainObject(node)) return;
  const groupType = typeof node.$type === "string" ? node.$type : inheritedType;

  if (Object.prototype.hasOwnProperty.call(node, "$value")) {
    out.set(prefix, {
      raw: node.$value,
      type: groupType || null,
    });
    return;
  }

  for (const [key, child] of Object.entries(node)) {
    if (key.startsWith("$")) continue;
    const nextPath = prefix ? `${prefix}.${key}` : key;
    collectTokens(child, nextPath, groupType, out);
  }
}

function formatDimension(val) {
  if (typeof val === "string") return val;
  if (typeof val === "number") return `${val}px`;
  if (isPlainObject(val) && val.value !== undefined) {
    return `${val.value}${val.unit || "px"}`;
  }
  return String(val);
}

function formatFontFamily(val) {
  if (typeof val === "string") return val;
  if (Array.isArray(val)) {
    return val
      .map((part) => {
        const s = String(part).trim();
        if (!s) return "";
        if (/^["'].*["']$/.test(s)) return s;
        if (/\s/.test(s)) return `"${s}"`;
        return s;
      })
      .filter(Boolean)
      .join(", ");
  }
  return String(val);
}

function formatSingleShadow(item) {
  if (typeof item === "string") return item;
  if (!isPlainObject(item)) return String(item);
  const parts = [];
  if (item.inset) parts.push("inset");
  parts.push(formatDimension(item.offsetX ?? 0));
  parts.push(formatDimension(item.offsetY ?? 0));
  if (item.blur !== undefined) parts.push(formatDimension(item.blur));
  if (item.spread !== undefined) parts.push(formatDimension(item.spread));
  if (item.color !== undefined) parts.push(formatColor(item.color));
  return parts.join(" ");
}

function formatShadow(val) {
  if (typeof val === "string") return val;
  if (Array.isArray(val)) return val.map(formatSingleShadow).join(", ");
  return formatSingleShadow(val);
}

function formatColor(val) {
  if (typeof val === "string") return val;
  if (isPlainObject(val)) {
    if (typeof val.hex === "string") return val.hex;
    if (Array.isArray(val.components)) {
      const space = val.colorSpace || "srgb";
      const comps = val.components.join(" ");
      if (typeof val.alpha === "number" && val.alpha < 1) {
        return `color(${space} ${comps} / ${val.alpha})`;
      }
      return `color(${space} ${comps})`;
    }
  }
  return String(val);
}

function formatValue(value, type) {
  if (value === null || value === undefined) return "";
  if (type === "dimension") return formatDimension(value);
  if (type === "fontFamily") return formatFontFamily(value);
  if (type === "shadow") return formatShadow(value);
  if (type === "color") return formatColor(value);
  if (typeof value === "object") {
    if (value.value !== undefined && value.unit !== undefined) {
      return formatDimension(value);
    }
    return formatShadow(value);
  }
  return String(value);
}

function resolveTokenValue(raw, type, tokenMap, trail) {
  if (trail.size > MAX_ALIAS_DEPTH) {
    throw new Error(`DTCG alias depth exceeded: ${Array.from(trail).join(" -> ")}`);
  }

  if (typeof raw === "string") {
    const exactMatch = raw.match(ALIAS_EXACT_RE);
    if (exactMatch) {
      const refPath = exactMatch[1].trim();
      if (trail.has(refPath)) {
        throw new Error(`Circular DTCG alias reference: ${refPath}`);
      }
      const target = tokenMap.get(refPath);
      if (!target) return raw;
      const nextTrail = new Set(trail);
      nextTrail.add(refPath);
      return resolveTokenValue(target.raw, target.type || type, tokenMap, nextTrail);
    }

    if (raw.includes("{")) {
      return raw.replace(ALIAS_INLINE_RE, (full, ref) => {
        const refPath = ref.trim();
        if (trail.has(refPath)) return full;
        const target = tokenMap.get(refPath);
        if (!target) return full;
        const nextTrail = new Set(trail);
        nextTrail.add(refPath);
        const resolved = resolveTokenValue(target.raw, target.type || null, tokenMap, nextTrail);
        return formatValue(resolved, target.type);
      });
    }

    return raw;
  }

  if (Array.isArray(raw)) {
    return raw.map((item) => resolveTokenValue(item, null, tokenMap, trail));
  }

  if (isPlainObject(raw)) {
    const out = {};
    for (const [k, v] of Object.entries(raw)) {
      out[k] = resolveTokenValue(v, null, tokenMap, trail);
    }
    return out;
  }

  return raw;
}

export function compileDtcgToCssVars(dtcgDoc) {
  if (!isPlainObject(dtcgDoc)) return {};

  const tokenMap = new Map();
  collectTokens(dtcgDoc, "", null, tokenMap);

  const resolvedMap = new Map();
  for (const [path, entry] of tokenMap.entries()) {
    const resolved = resolveTokenValue(entry.raw, entry.type, tokenMap, new Set([path]));
    resolvedMap.set(path, formatValue(resolved, entry.type));
  }

  const vars = {};
  for (const [cssVar, candidatePaths] of TOKEN_VAR_MAP) {
    for (const path of candidatePaths) {
      if (resolvedMap.has(path)) {
        vars[cssVar] = resolvedMap.get(path);
        break;
      }
    }
  }

  return vars;
}

function readPersistedThemeId() {
  const stored = readStorage(THEME_KEY);
  if (stored && stored.trim()) return stored.trim();
  if (typeof document !== "undefined") {
    const domId = document.documentElement?.dataset?.theme;
    if (domId && domId.trim()) return domId.trim();
  }
  return null;
}

function extractThemeMeta(dtcgDoc) {
  const ext = dtcgDoc?.$extensions?.["sh.twenty.theme"];
  if (!isPlainObject(ext)) return null;
  const name = typeof ext.name === "string" && ext.name.trim() ? ext.name.trim() : null;
  const id = slugify(ext.id || name);
  if (!id) return null;
  const shortName =
    typeof ext.shortName === "string" && ext.shortName.trim()
      ? ext.shortName.trim()
      : (name || id).split(/\s+/)[0];
  const colorScheme = ext.colorScheme === "dark" ? "dark" : "light";
  return {
    id,
    name: name || id,
    shortName,
    colorScheme,
  };
}

function createThemeRegistry() {
  const entries = new Map();
  const subscribers = new Set();
  const appliedProps = new Set();
  let activeId = readPersistedThemeId();

  function notify() {
    const snapshot = {
      activeId,
      themes: list(),
    };
    for (const fn of subscribers) {
      try {
        fn(snapshot);
      } catch {
        // Expected: isolate subscriber errors so one consumer cannot break others.
      }
    }
  }

  function applyDom(entry) {
    if (typeof document === "undefined" || !document.documentElement) return;
    const root = document.documentElement;
    root.dataset.theme = entry.id;
    root.style.colorScheme = entry.colorScheme;

    for (const prevProp of appliedProps) {
      if (!Object.prototype.hasOwnProperty.call(entry.vars, prevProp)) {
        root.style.removeProperty(prevProp);
        appliedProps.delete(prevProp);
      }
    }

    for (const [prop, value] of Object.entries(entry.vars)) {
      root.style.setProperty(prop, value);
      appliedProps.add(prop);
    }
  }

  function register(dtcgDoc) {
    if (!isPlainObject(dtcgDoc)) return null;
    const meta = extractThemeMeta(dtcgDoc);
    if (!meta) return null;

    const vars = compileDtcgToCssVars(dtcgDoc);
    const entry = Object.freeze({
      id: meta.id,
      name: meta.name,
      shortName: meta.shortName,
      colorScheme: meta.colorScheme,
      vars: Object.freeze({ ...vars }),
    });

    entries.set(entry.id, entry);

    const desiredId = activeId || readPersistedThemeId();
    if (desiredId === entry.id) {
      activeId = entry.id;
      applyDom(entry);
    } else if (!desiredId && entries.size === 1) {
      activeId = entry.id;
      applyDom(entry);
    }

    notify();
    return entry;
  }

  async function loadUrl(url) {
    const trimmed = String(url || "").trim();
    if (!trimmed) return null;
    const response = await fetch(trimmed, {
      headers: { Accept: "application/json" },
    });
    if (!response.ok) {
      throw new Error(`Failed to load DTCG theme from ${trimmed}: HTTP ${response.status}`);
    }
    const data = await response.json();
    if (Array.isArray(data)) {
      return data.map((doc) => register(doc)).filter(Boolean);
    }
    return register(data);
  }

  async function loadFromApp(slug, collection) {
    const appSlug = String(slug || "").trim();
    const colName = String(collection || "").trim();
    if (!appSlug || !colName) return [];

    const appsApi = typeof window !== "undefined" ? window.twenty?.apps : null;
    if (!appsApi || typeof appsApi.get !== "function") return [];

    const result = await appsApi.get({ slug: appSlug, collection: colName });
    let rawItems = [];
    if (Array.isArray(result)) {
      rawItems = result;
    } else if (Array.isArray(result?.items)) {
      rawItems = result.items;
    }

    const registered = [];
    for (const item of rawItems) {
      const doc = isPlainObject(item?.value) ? item.value : item;
      const entry = register(doc);
      if (entry) registered.push(entry);
    }
    return registered;
  }

  function list() {
    return Array.from(entries.values());
  }

  function get(id) {
    return entries.get(id) || null;
  }

  function current() {
    return activeId;
  }

  function apply(id, { persist = true } = {}) {
    const entry = entries.get(id);
    if (!entry) return null;

    activeId = entry.id;
    applyDom(entry);
    if (persist) {
      writeStorage(THEME_KEY, entry.id);
    }
    notify();
    return entry;
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    subscribers.add(fn);
    return () => {
      subscribers.delete(fn);
    };
  }

  // Sync cross-tab theme changes via native storage events with zero multiplayer dependency.
  if (typeof window !== "undefined") {
    window.addEventListener("storage", (evt) => {
      if (evt.key !== THEME_KEY) return;
      const incomingId = typeof evt.newValue === "string" ? evt.newValue.trim() : "";
      if (!incomingId || incomingId === activeId) return;
      if (entries.has(incomingId)) {
        apply(incomingId, { persist: false });
      } else {
        activeId = incomingId;
      }
    });
  }

  return Object.freeze({
    apply,
    current,
    get,
    list,
    loadFromApp,
    loadUrl,
    register,
    subscribe,
  });
}

export const themeRegistry = createThemeRegistry();
export default themeRegistry;
