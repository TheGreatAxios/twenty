/**
 * twenty.sh Studio Kit: Generic Composable Trigger Providers (@, #, /)
 * 100% optional Web Components discovered via <slot name="providers"> or registerProvider().
 * Zero dependencies. Capability-gated via twenty.capabilities() and twenty.apps.
 */

import { icons } from "../icons/index.js";
import { store } from "../multiplayer/sync.js";
import { escapeHtml, initials, sanitizeColor } from "../shared/dom.js";

const APPS_CACHE_TTL_MS = 5_000;
const CAPS_CACHE_TTL_MS = 5_000;
const COLLECTION_CACHE_TTL_MS = 5_000;

let appsCache = { expiresAt: 0, items: null, inflight: null };
let capsCache = { expiresAt: 0, value: null, inflight: null };
const collectionCache = new Map(); // `${slug}:${collection}` -> { expiresAt, items, inflight }

export async function getCapabilities({ force = false } = {}) {
  const now = Date.now();
  if (!force && capsCache.value && now < capsCache.expiresAt) {
    return capsCache.value;
  }
  if (!force && capsCache.inflight) {
    return capsCache.inflight;
  }

  const fn = typeof window !== "undefined" ? window.twenty?.capabilities : null;
  if (typeof fn !== "function") {
    const fallback = inferCapabilitiesFromClient();
    capsCache = { expiresAt: now + CAPS_CACHE_TTL_MS, value: fallback, inflight: null };
    return fallback;
  }

  const promise = (async () => {
    try {
      const res = await fn();
      const normalized = res && typeof res === "object" ? res : {};
      capsCache = { expiresAt: Date.now() + CAPS_CACHE_TTL_MS, value: normalized, inflight: null };
      return normalized;
    } catch {
      const fallback = inferCapabilitiesFromClient();
      capsCache = { expiresAt: Date.now() + CAPS_CACHE_TTL_MS, value: fallback, inflight: null };
      return fallback;
    }
  })();

  capsCache.inflight = promise;
  return promise;
}

function inferCapabilitiesFromClient() {
  const t = typeof window !== "undefined" ? window.twenty : null;
  const caps = {};
  if (t?.db) caps.db = true;
  if (t?.fs) caps.fs = true;
  if (t?.apps?.list) caps.apps = true;
  if (t?.ai) caps.ai = true;
  if (t?.id) caps.id = true;
  return caps;
}

function isLoopbackHost(hostname) {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "127.0.0.1" ||
    hostname === "::1" ||
    hostname === "[::1]"
  );
}

function isIpHostname(hostname) {
  return /^\d+(?:\.\d+){3}$/.test(hostname) || hostname.includes(":");
}

export function resolveAppUrl(slug, rawUrl) {
  const cleanSlug = String(slug || "").trim();
  const trimmedRaw = typeof rawUrl === "string" ? rawUrl.trim() : "";
  const hasHttpRaw = /^https?:\/\//i.test(trimmedRaw);

  if (typeof location !== "undefined") {
    const pathname = location.pathname || "";
    if (/^\/d\/[^/]+(?:\/|$)/.test(pathname)) {
      return cleanSlug ? `/d/${encodeURIComponent(cleanSlug)}/` : "/";
    }

    const host = location.hostname || "";
    const port = location.port ? `:${location.port}` : "";
    if (host.endsWith(".localhost") || host === "localhost") {
      if (host === `${cleanSlug}.localhost`) {
        return `${location.origin}/`;
      }
      if (cleanSlug) {
        return `${location.protocol}//${cleanSlug}.localhost${port}/`;
      }
      return `${location.origin}/`;
    }

    if (hasHttpRaw) {
      try {
        const parsed = new URL(trimmedRaw);
        const rawIsLocal = isLoopbackHost(parsed.hostname);
        const currentIsLocal = isLoopbackHost(host);
        if (!rawIsLocal || currentIsLocal) {
          return trimmedRaw;
        }
      } catch {
        // Fall through to subdomain resolution when rawUrl cannot be parsed.
      }
    }

    const dot = host.indexOf(".");
    if (cleanSlug && dot > 0 && !isIpHostname(host)) {
      return `${location.protocol}//${cleanSlug}.${host.slice(dot + 1)}${port}/`;
    }
  }

  if (hasHttpRaw) {
    return trimmedRaw;
  }
  return cleanSlug ? `/${encodeURIComponent(cleanSlug)}` : "/";
}

export function currentAppSlug() {
  if (typeof location === "undefined") return "";
  const pathMatch = (location.pathname || "").match(/^\/d\/([^/]+)(?:\/|$)/);
  if (pathMatch) {
    try {
      return decodeURIComponent(pathMatch[1]);
    } catch {
      return pathMatch[1];
    }
  }
  const host = location.hostname || "";
  const dot = host.indexOf(".");
  if (dot > 0) return host.slice(0, dot);
  return host;
}

export async function listVisibleApps({ force = false } = {}) {
  const now = Date.now();
  if (!force && appsCache.items && now < appsCache.expiresAt) {
    return appsCache.items;
  }
  if (!force && appsCache.inflight) {
    return appsCache.inflight;
  }

  const listFn = typeof window !== "undefined" ? window.twenty?.apps?.list : null;
  if (typeof listFn !== "function") {
    return [];
  }

  const promise = (async () => {
    try {
      const res = await listFn();
      const rawApps = Array.isArray(res?.apps) ? res.apps : Array.isArray(res) ? res : [];
      const items = rawApps
        .filter((a) => a && typeof a.slug === "string" && a.slug.trim())
        .map((a) => {
          const exportsObj = a.exports && typeof a.exports === "object" ? a.exports : {};
          const exportNames = Object.keys(exportsObj);
          return {
            slug: a.slug.trim(),
            url: resolveAppUrl(a.slug.trim(), a.url),
            visibility: String(a.visibility || "public"),
            updatedAt: Number(a.updated_at) || 0,
            exports: exportsObj,
            exportNames,
            exportCount: exportNames.length,
          };
        });
      appsCache = { expiresAt: Date.now() + APPS_CACHE_TTL_MS, items, inflight: null };
      return items;
    } catch {
      appsCache = { expiresAt: Date.now() + 1_500, items: [], inflight: null };
      return [];
    }
  })();

  appsCache.inflight = promise;
  return promise;
}

async function listExportedCollection(slug, collection) {
  const cacheKey = `${slug}:${collection}`;
  const now = Date.now();
  const cached = collectionCache.get(cacheKey);
  if (cached && cached.items && now < cached.expiresAt) {
    return cached.items;
  }
  if (cached && cached.inflight) {
    return cached.inflight;
  }

  const getFn = typeof window !== "undefined" ? window.twenty?.apps?.get : null;
  if (typeof getFn !== "function") {
    return [];
  }

  const entry = { expiresAt: 0, items: null, inflight: null };
  const promise = (async () => {
    try {
      const res = await getFn({ slug, collection });
      const rawItems = Array.isArray(res?.items) ? res.items : Array.isArray(res) ? res : [];
      const parsed = rawItems
        .filter((item) => item && typeof item === "object")
        .map((item) => normalizeRowItem(slug, collection, item));
      entry.items = parsed;
      entry.expiresAt = Date.now() + COLLECTION_CACHE_TTL_MS;
      entry.inflight = null;
      return parsed;
    } catch {
      entry.items = [];
      entry.expiresAt = Date.now() + 1_500;
      entry.inflight = null;
      return [];
    }
  })();

  entry.inflight = promise;
  collectionCache.set(cacheKey, entry);
  return promise;
}

function normalizeRowItem(slug, collection, item) {
  const key = String(item.key || item.id || "");
  const val = item.value && typeof item.value === "object" ? item.value : item;
  const cells = val.cells && typeof val.cells === "object" ? val.cells : val;

  const title =
    firstNonEmptyString([
      cells.feature,
      cells.title,
      cells.name,
      cells.label,
      val.title,
      val.name,
      val.label,
      val.feature,
    ]) ||
    firstStringProperty(cells) ||
    key ||
    "Untitled";

  const status = firstNonEmptyString([
    cells.status,
    val.status,
    cells.state,
    val.state,
    cells.owner,
    val.owner,
  ]);

  return {
    kind: "row",
    slug,
    collection,
    key,
    title,
    status,
  };
}

function firstNonEmptyString(values) {
  for (const v of values) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

function firstStringProperty(obj) {
  if (!obj || typeof obj !== "object") return "";
  for (const [k, v] of Object.entries(obj)) {
    if (k === "id" || k === "key") continue;
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

export function isTriggerProvider(candidate) {
  return Boolean(
    candidate &&
      typeof candidate.trigger === "string" &&
      candidate.trigger.length === 1 &&
      typeof candidate.query === "function" &&
      typeof candidate.renderItem === "function" &&
      typeof candidate.onSelect === "function",
  );
}

export class TwentyProviderElement extends HTMLElement {
  connectedCallback() {
    this.hidden = true;
  }

  get trigger() {
    return this.getAttribute("trigger") || "";
  }

  get label() {
    return this.getAttribute("label") || "Suggestions";
  }

  isAvailable(_capabilities) {
    return true;
  }

  async query(_text, _context) {
    return [];
  }

  renderItem(item) {
    return `<span class="tc-prov-title">${escapeHtml(String(item ?? ""))}</span>`;
  }

  onSelect(_item, _host) {
    // Subclasses override to insert tokens or execute commands.
  }
}

export class TwentyMentionProvider extends TwentyProviderElement {
  get trigger() {
    return "@";
  }

  get label() {
    return "People";
  }

  isAvailable() {
    return true;
  }

  async query(text, context) {
    const room = context?.room || "studio";
    const q = String(text || "").trim().toLowerCase();
    const people = store.getPresence(room);
    return people.filter((person) => {
      if (!q) return true;
      const name = String(person.name || "").toLowerCase();
      const role = String(person.role || "").toLowerCase();
      return name.includes(q) || role.includes(q);
    });
  }

  renderItem(person) {
    const color = escapeHtml(sanitizeColor(person.color, person.id));
    const badge = escapeHtml(initials(person.name));
    const name = escapeHtml(person.name);
    const meta = escapeHtml(person.role || person.status || "Member");
    const meTag = person.isMe ? `<span class="tc-prov-tag">You</span>` : "";
    return `
      <span class="tc-prov-avatar" style="background:${color}">${badge}</span>
      <span class="tc-prov-main">
        <span class="tc-prov-title">${name}</span>
        <span class="tc-prov-sub">${meta}</span>
      </span>
      ${meTag}
    `;
  }

  onSelect(person, host) {
    if (!person?.name) return;
    host.replaceTriggerToken(`@${person.name} `);
  }
}

function humanizeCollectionName(name) {
  return (
    String(name || "data")
      .replace(/^table-rows-/i, "")
      .replace(/[-_]+/g, " ")
      .trim() || "data"
  );
}

export class TwentyPageProvider extends TwentyProviderElement {
  get trigger() {
    return "#";
  }

  get label() {
    return "Pages & Data";
  }

  isAvailable(capabilities) {
    return Boolean(
      capabilities?.apps ||
        (typeof window !== "undefined" && typeof window.twenty?.apps?.list === "function"),
    );
  }

  async query(text) {
    const raw = String(text || "");
    const apps = await listVisibleApps();
    const selfSlug = currentAppSlug().toLowerCase();

    const slashIdx = raw.indexOf("/");
    if (slashIdx === -1) {
      const q = raw.trim().toLowerCase();
      return apps
        .filter((app) => {
          const isSelf = Boolean(selfSlug && app.slug.toLowerCase() === selfSlug);
          if (isSelf && app.exportCount === 0) return false;
          if (!q) return true;
          if (app.slug.toLowerCase().includes(q)) return true;
          if (isSelf && app.exportNames.some((name) => name.toLowerCase().includes(q))) {
            return true;
          }
          return false;
        })
        .map((app) => {
          const isSelf = Boolean(selfSlug && app.slug.toLowerCase() === selfSlug);
          return {
            kind: isSelf ? "app-data" : "app",
            slug: app.slug,
            url: app.url,
            visibility: app.visibility,
            exportCount: app.exportCount,
            exportNames: app.exportNames,
          };
        });
    }

    const slug = raw.slice(0, slashIdx).trim().toLowerCase();
    const rowQuery = raw.slice(slashIdx + 1).trim().toLowerCase();
    const app = apps.find((a) => a.slug.toLowerCase() === slug);
    if (!app) return [];

    const isSelf = Boolean(selfSlug && app.slug.toLowerCase() === selfSlug);
    const results = [];
    if (!rowQuery && !isSelf) {
      results.push({
        kind: "app-link",
        slug: app.slug,
        url: app.url,
        visibility: app.visibility,
        exportCount: app.exportCount,
      });
    }

    const firstCollection = app.exportNames[0];
    if (!firstCollection) {
      return results;
    }

    const rows = await listExportedCollection(app.slug, firstCollection);
    for (const row of rows) {
      if (rowQuery) {
        const hay = `${row.title} ${row.status} ${row.key}`.toLowerCase();
        if (!hay.includes(rowQuery)) continue;
      }
      results.push({
        ...row,
        url: app.url,
      });
    }

    return results;
  }

  renderItem(item) {
    if (item.kind === "row") {
      const title = escapeHtml(item.title);
      const status = item.status ? `<span class="tc-prov-tag">${escapeHtml(item.status)}</span>` : "";
      const sub = escapeHtml(`${item.slug} / ${item.collection}`);
      return `
        <span class="tc-prov-glyph">${icons.columns(13)}</span>
        <span class="tc-prov-main">
          <span class="tc-prov-title">${title}</span>
          <span class="tc-prov-sub">${sub}</span>
        </span>
        ${status}
      `;
    }

    if (item.kind === "app-data") {
      const slug = escapeHtml(item.slug);
      const firstLabel = humanizeCollectionName(item.exportNames?.[0]);
      const extra = item.exportCount > 1 ? ` (+${item.exportCount - 1})` : "";
      const sub = escapeHtml(`Browse ${firstLabel} rows${extra}`);
      return `
        <span class="tc-prov-glyph">${icons.columns(13)}</span>
        <span class="tc-prov-main">
          <span class="tc-prov-title">#${slug}/</span>
          <span class="tc-prov-sub">${sub}</span>
        </span>
        <span class="tc-prov-tag">Browse /</span>
      `;
    }

    const slug = escapeHtml(item.slug);
    const exportLabel =
      item.exportCount > 0
        ? `${item.exportCount} ${item.exportCount === 1 ? "export" : "exports"}`
        : "page";
    const sub =
      item.kind === "app-link"
        ? "Insert page link"
        : `${escapeHtml(item.visibility)} · ${exportLabel}`;
    const drillHint =
      item.kind === "app" && item.exportCount > 0
        ? `<span class="tc-prov-tag">Browse /</span>`
        : `<span class="tc-prov-tag">${escapeHtml(item.visibility)}</span>`;

    return `
      <span class="tc-prov-glyph">${icons.file(13)}</span>
      <span class="tc-prov-main">
        <span class="tc-prov-title">#${slug}</span>
        <span class="tc-prov-sub">${sub}</span>
      </span>
      ${drillHint}
    `;
  }

  onSelect(item, host) {
    if (!item) return;
    if (item.kind === "app-data" || (item.kind === "app" && item.exportCount > 0)) {
      host.replaceTriggerToken(`#${item.slug}/`, { keepOpen: true });
      return;
    }
    if (item.kind === "app" || item.kind === "app-link") {
      host.replaceTriggerToken(`#${item.slug} `);
      return;
    }
    if (item.kind === "row") {
      const statusPart = item.status ? ` · ${item.status}` : "";
      host.replaceTriggerToken(`#[${item.slug}/${item.title}${statusPart}] `);
    }
  }
}

export class TwentyCommandProvider extends TwentyProviderElement {
  get trigger() {
    return "/";
  }

  get label() {
    return "Commands";
  }

  isAvailable() {
    return true;
  }

  _buildCommands(capabilities) {
    const caps = capabilities && typeof capabilities === "object" ? capabilities : {};
    const t = typeof window !== "undefined" ? window.twenty : null;
    const cmds = [];

    if (caps.fs || t?.fs) {
      cmds.push({
        id: "attach",
        name: "/attach",
        usage: "/attach",
        description: "Attach files from your computer",
        capability: "fs",
        icon: "paperclip",
        requiresArg: false,
      });
    }

    if (caps.db || t?.db) {
      cmds.push({
        id: "export",
        name: "/export",
        usage: "/export",
        description: "Download this room transcript as JSON",
        capability: "db",
        icon: "download",
        requiresArg: false,
      });
    }

    if (caps.apps || t?.apps?.list) {
      cmds.push({
        id: "apps",
        name: "/apps",
        usage: "/apps",
        description: "List connected apps and exported collections",
        capability: "apps",
        icon: "columns",
        requiresArg: false,
      });
    }

    if (caps.ai || t?.ai) {
      cmds.push({
        id: "ai",
        name: "/ai",
        usage: "/ai <prompt>",
        description: "Ask AI and post the response in chat",
        capability: "ai",
        icon: "sparkle",
        requiresArg: true,
      });
    }

    cmds.push({
      id: "status",
      name: "/status",
      usage: "/status <text>",
      description: "Update your live presence status",
      capability: "presence",
      icon: "users",
      requiresArg: true,
    });

    return cmds;
  }

  async query(text, context) {
    const caps = context?.capabilities || (await getCapabilities());
    const cmds = this._buildCommands(caps);
    const raw = String(text || "");
    const spaceIdx = raw.indexOf(" ");
    const cmdToken = (spaceIdx === -1 ? raw : raw.slice(0, spaceIdx)).trim().toLowerCase();
    const arg = spaceIdx === -1 ? "" : raw.slice(spaceIdx + 1).trim();

    return cmds
      .filter((cmd) => !cmdToken || cmd.id.startsWith(cmdToken) || cmd.description.toLowerCase().includes(cmdToken))
      .map((cmd) => ({ ...cmd, arg }));
  }

  renderItem(cmd) {
    const iconFn = icons[cmd.icon] || icons.command;
    const label = cmd.arg ? `${cmd.name} ${cmd.arg}` : cmd.usage;
    return `
      <span class="tc-prov-glyph">${iconFn(13)}</span>
      <span class="tc-prov-main">
        <span class="tc-prov-title">${escapeHtml(label)}</span>
        <span class="tc-prov-sub">${escapeHtml(cmd.description)}</span>
      </span>
      <span class="tc-prov-tag">${escapeHtml(cmd.capability)}</span>
    `;
  }

  async onSelect(cmd, host) {
    if (!cmd) return;

    if (cmd.id === "attach") {
      host.clearTriggerToken();
      host.openFilePicker();
      return;
    }

    if (cmd.id === "export") {
      host.clearTriggerToken();
      host.exportTranscript();
      return;
    }

    if (cmd.id === "apps") {
      host.clearTriggerToken();
      const apps = await listVisibleApps({ force: true });
      if (apps.length === 0) {
        host.showNotice("No connected apps available.", { tone: "info" });
        return;
      }
      const summary = apps
        .map((a) => (a.exportCount > 0 ? `#${a.slug} (${a.exportNames.join(", ")})` : `#${a.slug}`))
        .join(" · ");
      host.showNotice(`Connected apps: ${summary}`, { tone: "info" });
      return;
    }

    if (cmd.id === "status") {
      if (!cmd.arg) {
        host.replaceTriggerToken("/status ", { keepOpen: true });
        return;
      }
      host.clearTriggerToken();
      store.updateMe({ status: cmd.arg });
      host.showNotice(`Status updated to "${cmd.arg}".`, { tone: "info" });
      return;
    }

    if (cmd.id === "ai") {
      if (!cmd.arg) {
        host.replaceTriggerToken("/ai ", { keepOpen: true });
        return;
      }
      host.clearTriggerToken();
      const aiApi = typeof window !== "undefined" ? window.twenty?.ai : null;
      if (!aiApi || typeof aiApi.send !== "function") {
        host.showNotice("AI capability is not granted for this app.", { tone: "danger" });
        return;
      }
      host.showNotice("Asking AI…", { tone: "info" });
      try {
        const res = await aiApi.send({ prompt: cmd.arg });
        const reply =
          typeof res === "string"
            ? res
            : res?.content || res?.text || res?.message?.content || res?.choices?.[0]?.message?.content || "";
        if (reply && typeof host.postAssistantMessage === "function") {
          await host.postAssistantMessage(String(reply).trim(), {
            authorName: "AI",
            authorRole: "Assistant",
          });
          host.showNotice("AI response posted.", { tone: "info" });
        } else {
          host.showNotice("AI returned an empty response.", { tone: "info" });
        }
      } catch {
        host.showNotice("AI request failed.", { tone: "danger" });
      }
    }
  }
}

if (typeof customElements !== "undefined") {
  if (!customElements.get("twenty-mention-provider")) {
    customElements.define("twenty-mention-provider", TwentyMentionProvider);
  }
  if (!customElements.get("twenty-page-provider")) {
    customElements.define("twenty-page-provider", TwentyPageProvider);
  }
  if (!customElements.get("twenty-command-provider")) {
    customElements.define("twenty-command-provider", TwentyCommandProvider);
  }
}
