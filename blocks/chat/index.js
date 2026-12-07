/**
 * twenty.sh Studio Kit: <twenty-chat room="studio">
 * Live conversation surface backed by twenty.id, twenty.db, and twenty.fs.
 * Zero dependencies. Static shell + targeted DOM updates.
 */

import { icons } from "../icons/index.js";
import { getCapabilities, isTriggerProvider, resolveAppUrl } from "../triggers/index.js";
import { store } from "../multiplayer/sync.js";
import {
  SHARED_BASE_CSS,
  bytesToBase64,
  escapeHtml,
  formatBytes,
  formatTime,
  initials,
  makeId,
  safeFilename,
  sanitizeColor,
  slugify,
} from "../shared/dom.js";

const DEFAULT_ROOM = "studio";
const DEFAULT_TOPIC = "Design & component craft";
const GROUP_WINDOW_MS = 5 * 60 * 1000;
const MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024;
const MAX_ATTACHMENT_CACHE_ENTRIES = 20;
const NEAR_BOTTOM_PX = 80;
const QUICK_REACTIONS = Object.freeze(["👍", "🔥", "👀", "✨"]);
const SEED_SPEC_CONTENT = `# Studio Kit — Token & Interaction Notes

- Palette: Desert Paper (default), Obsidian Atelier, Klein Vellum
- Motion: cubic-bezier(0.16, 1, 0.3, 1), respects prefers-reduced-motion
- Numerals: tabular-nums on all timestamps, counts, and file sizes
- Attachments: 4 MB client upload limit
`;
const SEED_SPEC_PATH = "chat/studio-token-notes.md";
const TYPING_THROTTLE_MS = 1_800;
const UNDO_TOAST_MS = 4_000;

/* Bounded LRU cache shared across re-renders so twenty.fs blobs are never re-fetched */
const attachmentCache = new Map(); // path -> { dataUrl, contentType, sizeBytes }
const attachmentInflight = new Map(); // path -> Promise

function base64ToBlob(base64, contentType) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: contentType });
}

function getCachedAttachment(path) {
  const entry = attachmentCache.get(path);
  if (!entry) return null;
  attachmentCache.delete(path);
  attachmentCache.set(path, entry);
  return entry;
}

function setCachedAttachment(path, blob, contentType, sizeBytes) {
  const prev = attachmentCache.get(path);
  if (prev) {
    if (prev.dataUrl?.startsWith("blob:")) URL.revokeObjectURL(prev.dataUrl);
    attachmentCache.delete(path);
  }
  while (attachmentCache.size >= MAX_ATTACHMENT_CACHE_ENTRIES) {
    const oldestKey = attachmentCache.keys().next().value;
    const oldest = attachmentCache.get(oldestKey);
    if (oldest?.dataUrl?.startsWith("blob:")) URL.revokeObjectURL(oldest.dataUrl);
    attachmentCache.delete(oldestKey);
  }
  const entry = {
    dataUrl: URL.createObjectURL(blob),
    contentType,
    sizeBytes: sizeBytes || blob.size || 0,
  };
  attachmentCache.set(path, entry);
  return entry;
}

function safeCollectionRoom(room) {
  return slugify(room).slice(0, 48) || DEFAULT_ROOM;
}

function makeMessageId() {
  return makeId(`m-${Date.now()}`);
}

function safeImageUrl(url) {
  if (typeof url !== "string") return "";
  const trimmed = url.trim();
  if (!/^(?:data:image\/|blob:)/i.test(trimmed)) return "";
  if (/["'<>\r\n]/.test(trimmed)) return "";
  return trimmed;
}

function sanitizeContentType(raw) {
  const cleaned = String(raw || "application/octet-stream").replace(/[;"'<>\r\n\s]+/g, "");
  return cleaned || "application/octet-stream";
}

function dayKey(ts) {
  const d = new Date(Number(ts));
  if (Number.isNaN(d.getTime())) return "unknown";
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function formatDayLabel(ts) {
  const date = new Date(Number(ts));
  if (Number.isNaN(date.getTime())) return "";
  const now = new Date();
  const todayKey = dayKey(now.getTime());
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  const targetKey = dayKey(date.getTime());

  if (targetKey === todayKey) return "Today";
  if (targetKey === dayKey(yesterday.getTime())) return "Yesterday";

  const sameYear = date.getFullYear() === now.getFullYear();
  return date.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    ...(sameYear ? {} : { year: "numeric" }),
  });
}

function fileExtension(name) {
  const raw = String(name || "");
  const dot = raw.lastIndexOf(".");
  if (dot <= 0 || dot === raw.length - 1) return "FILE";
  return raw.slice(dot + 1).toUpperCase().slice(0, 5);
}

function isImageType(contentType, name) {
  if (typeof contentType === "string" && contentType.toLowerCase().startsWith("image/")) {
    return true;
  }
  return /\.(png|jpe?g|gif|webp|avif|svg)$/i.test(String(name || ""));
}

function readFileAsDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
    reader.readAsDataURL(file);
  });
}

function normalizeReactions(raw) {
  const result = {};
  if (!raw || typeof raw !== "object") return result;
  for (const [emoji, list] of Object.entries(raw)) {
    if (!Array.isArray(list) || list.length === 0) continue;
    const seen = new Set();
    const cleaned = [];
    for (const item of list) {
      if (!item) continue;
      const id = typeof item === "string" ? item : String(item.id || "");
      const name = typeof item === "string" ? item : String(item.name || id);
      if (!id || seen.has(id)) continue;
      seen.add(id);
      cleaned.push({ id, name });
    }
    if (cleaned.length > 0) result[emoji] = cleaned;
  }
  return result;
}

function compareMessages(a, b) {
  return a.createdAt - b.createdAt || String(a.id).localeCompare(String(b.id));
}

function normalizeMessage(raw, fallbackKey) {
  if (!raw || typeof raw !== "object") return null;
  const id = String(raw.id || fallbackKey || makeMessageId());
  const authorId = String(raw.authorId || "anon");
  const authorName = String(raw.authorName || "Member");
  const parsedTs = Number(raw.createdAt ?? raw.ts);
  const createdAt = Number.isFinite(parsedTs) && parsedTs > 0 ? parsedTs : Number(fallbackKey) || 0;
  return {
    id,
    room: String(raw.room || DEFAULT_ROOM),
    authorId,
    authorName,
    authorRole: String(raw.authorRole || ""),
    authorColor: sanitizeColor(raw.authorColor, authorId),
    text: String(raw.text || ""),
    createdAt,
    editedAt: raw.editedAt ? Number(raw.editedAt) : null,
    replyTo:
      raw.replyTo && typeof raw.replyTo === "object"
        ? {
            id: String(raw.replyTo.id || ""),
            authorName: String(raw.replyTo.authorName || "Member"),
            authorColor: sanitizeColor(raw.replyTo.authorColor, raw.replyTo.authorName || raw.replyTo.id),
            text: String(raw.replyTo.text || ""),
          }
        : null,
    reactions: normalizeReactions(raw.reactions),
    attachments: Array.isArray(raw.attachments)
      ? raw.attachments
          .filter((a) => a && typeof a === "object" && a.path)
          .map((a) => ({
            path: String(a.path),
            name: String(a.name || "attachment"),
            content_type: sanitizeContentType(a.content_type),
            size_bytes: Number(a.size_bytes) || 0,
          }))
      : [],
  };
}

function formatSnippet(text, max = 96) {
  const single = String(text || "").replace(/\s+/g, " ").trim();
  if (!single) return "Attachment";
  if (single.length <= max) return single;
  return `${single.slice(0, max - 1)}…`;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function highlightPlainSegment(segment, query, matchCounter) {
  const raw = String(segment ?? "");
  if (!query) return escapeHtml(raw).replace(/\n/g, "<br>");
  const escapedQuery = escapeRegExp(String(query));
  if (!escapedQuery) return escapeHtml(raw).replace(/\n/g, "<br>");
  const re = new RegExp(escapedQuery, "gi");
  const parts = [];
  let lastIdx = 0;
  for (const match of raw.matchAll(re)) {
    const start = match.index ?? 0;
    if (start > lastIdx) {
      parts.push(escapeHtml(raw.slice(lastIdx, start)));
    }
    const idx = matchCounter.count;
    matchCounter.count += 1;
    parts.push(`<mark class="tc-mark" data-match-index="${idx}">${escapeHtml(match[0])}</mark>`);
    lastIdx = start + match[0].length;
  }
  if (lastIdx < raw.length) {
    parts.push(escapeHtml(raw.slice(lastIdx)));
  }
  return parts.join("").replace(/\n/g, "<br>");
}

function buildMentionRegex(room) {
  const people = store.getPresence(room);
  const fullNames = people
    .map((p) => String(p.name || "").trim())
    .filter(Boolean)
    .sort((a, b) => b.length - a.length)
    .map(escapeRegExp);
  const nameAlt = fullNames.length > 0 ? `${fullNames.join("|")}|` : "";
  return new RegExp(
    `(^|\\s)(#\\[([a-z0-9][a-z0-9_-]*)\\/([^\\]\\n]+)\\]|#([a-z0-9][a-z0-9_-]*):([a-z0-9._-]+):([a-z0-9._-]+)\\|([^|\\n]+?)(?:\\|([^|\\s\\n]+))?(?=\\s|$|[.,!?;:])|#([a-z0-9][a-z0-9_-]*)(?:\\/([A-Za-z0-9._-]+))?|@(${nameAlt}[A-Za-z0-9._-]+))`,
    "g",
  );
}

function renderRefChipHtml(slug, itemLabel, statusLabel) {
  const href = escapeHtml(resolveAppUrl(slug));
  const safeSlug = escapeHtml(slug);
  const labelPart = itemLabel
    ? `<span class="tc-chip-sep">/</span><span class="tc-chip-label">${escapeHtml(itemLabel)}</span>`
    : "";
  const statusPart = statusLabel ? `<span class="tc-chip-status">${escapeHtml(statusLabel)}</span>` : "";
  return `<a class="tc-chip tc-chip-ref" href="${href}" target="_blank" rel="noopener"><span class="tc-chip-slug">#${safeSlug}</span>${labelPart}${statusPart}</a>`;
}

function renderHighlightedText(text, query, matchCounter, mentionRe) {
  const raw = String(text || "");
  if (!raw) return "";

  mentionRe.lastIndex = 0;
  const out = [];
  let lastIdx = 0;

  for (const match of raw.matchAll(mentionRe)) {
    const fullIndex = match.index ?? 0;
    const prefix = match[1] || "";
    const tokenStart = fullIndex + prefix.length;

    if (tokenStart > lastIdx) {
      out.push(highlightPlainSegment(raw.slice(lastIdx, tokenStart), query, matchCounter));
    }

    if (match[3]) {
      const parts = (match[4] || "").split(" · ");
      out.push(renderRefChipHtml(match[3], parts[0] || "", parts.length > 1 ? parts.slice(1).join(" · ") : ""));
    } else if (match[5]) {
      out.push(renderRefChipHtml(match[5], match[8] || "", match[9] || ""));
    } else if (match[10]) {
      out.push(renderRefChipHtml(match[10], match[11] || "", ""));
    } else if (match[12]) {
      out.push(`<span class="tc-chip tc-chip-mention">@${escapeHtml(match[12])}</span>`);
    }

    lastIdx = fullIndex + match[0].length;
  }

  if (lastIdx < raw.length) {
    out.push(highlightPlainSegment(raw.slice(lastIdx), query, matchCounter));
  }

  return out.join("");
}

function getDb() {
  const db = typeof window !== "undefined" ? window.twenty?.db : null;
  return db && typeof db.list === "function" && typeof db.put === "function" ? db : null;
}

function getFs() {
  const fs = typeof window !== "undefined" ? window.twenty?.fs : null;
  return fs && typeof fs.put === "function" && typeof fs.get === "function" ? fs : null;
}

async function fetchAttachmentData(att) {
  if (!att || !att.path) return null;
  const cached = getCachedAttachment(att.path);
  if (cached) return cached;
  if (attachmentInflight.has(att.path)) return attachmentInflight.get(att.path);

  const promise = (async () => {
    const fs = getFs();
    if (!fs) return null;
    try {
      const res = await fs.get({ path: att.path });
      if (!res || !res.data_base64) return null;
      const contentType = sanitizeContentType(res.content_type || att.content_type);
      const cleanBase64 = String(res.data_base64).replace(/[^A-Za-z0-9+/=]/g, "");
      const blob = base64ToBlob(cleanBase64, contentType);
      return setCachedAttachment(
        att.path,
        blob,
        contentType,
        Number(res.size_bytes) || att.size_bytes || blob.size,
      );
    } catch {
      return null;
    } finally {
      attachmentInflight.delete(att.path);
    }
  })();

  attachmentInflight.set(att.path, promise);
  return promise;
}

function triggerDownload(url, filename) {
  if (typeof url !== "string" || !/^(?:data:|blob:)/i.test(url.trim())) return;
  const link = document.createElement("a");
  link.href = url;
  link.download = filename || "download";
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
}

const CHAT_STYLES = `
  ${SHARED_BASE_CSS}

  :host {
    display: flex;
    flex-direction: column;
    position: relative;
    width: 100%;
    height: 100%;
    min-height: 460px;
    background: var(--surface);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    border: var(--border-w, 1px) solid var(--line);
    border-radius: var(--r-lg);
    box-shadow: var(--shadow-sm), var(--bevel);
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }

  .tabular-nums { font-variant-numeric: tabular-nums; }
  button { font: inherit; color: inherit; background: none; border: none; padding: 0; cursor: pointer; }
  button:focus-visible, input:focus-visible, textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }

  :host([compact]) { min-height: 0; }
  :host([compact]) .tc-header { display: none; }
  :host([compact]) .tc-viewport { padding: 12px 14px; }
  :host([compact]) .tc-msg { padding: 5px 4px; margin: 0 -4px; border-radius: var(--r-sm); }
  :host([compact]) .tc-day-divider { margin: 10px 0 6px; }
  :host([compact]) .tc-typing-bar { padding: 0 14px; }
  :host([compact]) .tc-composer-dock { padding: 8px 10px; }
  :host([compact]) .tc-trigger-popover { left: 10px; right: 10px; }

  /* Shared button & ellipsis primitives */
  .tc-icon-btn, .tc-search-btn, .tc-file-dl, .tc-rail-btn, .tc-draft-remove, .tc-attach-btn, .tc-send-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--r-sm);
    flex-shrink: 0;
    transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease), opacity var(--fast) var(--ease), transform var(--fast) var(--ease);
  }
  .tc-topic, .tc-quote-text, .tc-file-name, .tc-prov-title, .tc-prov-sub, .tc-reply-snippet, .tc-draft-name, .tc-lightbox-name {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .tc-header {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 13px 16px; border-bottom: var(--border-w, 1px) solid var(--line);
    background: var(--surface); flex-shrink: 0; z-index: 4;
  }
  .tc-header-left { display: flex; align-items: baseline; gap: 10px; min-width: 0; }
  .tc-room {
    display: inline-flex; align-items: baseline; gap: 3px;
    font-size: 14.5px; font-weight: 600; letter-spacing: -0.015em; color: var(--ink); white-space: nowrap;
  }
  .tc-room-hash { color: var(--muted); font-weight: 500; }
  .tc-topic { font-size: 12.5px; color: var(--muted); }
  .tc-header-right { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
  .tc-icon-btn { width: 28px; height: 28px; color: var(--muted); }
  .tc-icon-btn:hover { background: var(--surface-2); color: var(--ink); }
  .tc-icon-btn.is-active { background: var(--accent-soft); color: var(--accent); }

  .tc-search-wrap {
    display: grid; grid-template-rows: 0fr; opacity: 0; border-bottom: 0 solid transparent;
    background: var(--surface-2); flex-shrink: 0; z-index: 3;
    transition: grid-template-rows var(--med) var(--ease), opacity var(--fast) var(--ease), border-color var(--fast) var(--ease);
  }
  .tc-search-wrap.is-open { grid-template-rows: 1fr; opacity: 1; border-bottom: 1px solid var(--line); }
  .tc-search-inner { overflow: hidden; }
  .tc-search-bar { display: flex; align-items: center; gap: 8px; padding: 7px 14px; }
  .tc-search-icon { display: inline-flex; color: var(--muted); flex-shrink: 0; }
  .tc-search-input {
    flex: 1; min-width: 0; padding: 3px 7px; border: 1px solid transparent; border-radius: var(--r-sm);
    background: transparent; color: var(--ink); font: inherit; font-size: 13px; outline: none;
    transition: border-color var(--fast) var(--ease), background-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease);
  }
  .tc-search-input:focus, .tc-search-input:focus-visible { outline: none; background: var(--surface); border-color: var(--accent); box-shadow: 0 0 0 3px var(--ring); }
  .tc-search-input::placeholder { color: var(--muted); }
  .tc-search-count { font-size: 11.5px; color: var(--muted); white-space: nowrap; padding: 0 4px; }
  .tc-search-nav { display: inline-flex; align-items: center; gap: 2px; }
  .tc-search-btn { width: 24px; height: 24px; color: var(--ink-2); }
  .tc-search-btn:hover:not(:disabled) { background: var(--surface-hover); color: var(--ink); }
  .tc-search-btn:disabled { opacity: 0.35; cursor: default; }

  .tc-body-wrap { position: relative; flex: 1; min-height: 0; display: flex; flex-direction: column; }
  .tc-viewport {
    flex: 1; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 14px 0 18px;
    scroll-behavior: auto; scrollbar-width: thin; scrollbar-color: var(--line-strong) transparent;
  }
  .tc-viewport::-webkit-scrollbar { width: 7px; }
  .tc-viewport::-webkit-scrollbar-thumb { background: var(--line-strong); border-radius: var(--r-pill); border: 2px solid transparent; background-clip: content-box; }
  .tc-stream { display: flex; flex-direction: column; min-height: 100%; justify-content: flex-end; }
  .tc-empty { margin: auto; padding: 36px 24px; text-align: center; color: var(--muted); font-size: 13px; }

  .tc-day-divider { display: flex; align-items: center; gap: 12px; margin: 14px 18px 8px; user-select: none; }
  .tc-day-divider:first-child { margin-top: 2px; }
  .tc-day-line { flex: 1; height: 1px; background: var(--line); }
  .tc-day-label { font-size: 11px; font-weight: 500; letter-spacing: 0.02em; color: var(--muted); white-space: nowrap; }

  .tc-msg { position: relative; padding: 5px 18px 5px 16px; transition: background-color var(--fast) var(--ease); }
  .tc-msg.is-first { margin-top: 10px; padding-top: 6px; }
  .tc-msg.is-grouped { padding-top: 2px; padding-bottom: 3px; }
  .tc-msg:hover, .tc-msg.is-editing { background: var(--surface-2); }
  .tc-msg.is-pulse { animation: tc-pulse 1.3s var(--ease); }
  @keyframes tc-pulse { 0%, 45% { background: var(--accent-soft); } 100% { background: transparent; } }

  .tc-msg-grid { display: grid; grid-template-columns: 30px minmax(0, 1fr); column-gap: 12px; align-items: start; }
  .tc-gutter { width: 30px; display: flex; justify-content: center; align-items: flex-start; }
  .tc-avatar {
    width: 30px; height: 30px; border-radius: var(--r-pill, 999px);
    display: inline-flex; align-items: center; justify-content: center;
    font-size: 11px; font-weight: 600; letter-spacing: 0.02em; color: #fff;
    flex-shrink: 0; margin-top: 2px; box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.22), var(--shadow-sm); user-select: none;
  }
  .tc-gutter-time {
    font-size: 10.5px; color: var(--muted); line-height: 21px; opacity: 0;
    transition: opacity var(--fast) var(--ease); user-select: none; white-space: nowrap;
  }
  .tc-msg:hover .tc-gutter-time { opacity: 1; }
  .tc-msg-content { min-width: 0; }
  .tc-meta { display: flex; align-items: baseline; gap: 7px; margin-bottom: 2px; flex-wrap: wrap; }
  .tc-author { font-size: 13.5px; font-weight: 600; color: var(--ink); letter-spacing: -0.01em; }
  .tc-time { font-size: 11px; color: var(--muted); }

  .tc-quote {
    display: flex; align-items: baseline; gap: 7px; margin: 2px 0 5px; padding: 4px 9px;
    border-left: 2px solid var(--accent); border-radius: 0 var(--r-sm) var(--r-sm) 0;
    background: var(--surface-2); font-size: 12px; color: var(--muted); text-align: left; max-width: 100%;
    transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease);
  }
  .tc-msg:hover .tc-quote { background: var(--surface-hover); }
  .tc-quote:hover { color: var(--ink); }
  .tc-quote-author { font-weight: 600; color: var(--ink-2); white-space: nowrap; flex-shrink: 0; }
  .tc-quote-text { min-width: 0; }

  .tc-text { font-size: 14px; line-height: 1.52; color: var(--ink); word-wrap: break-word; overflow-wrap: anywhere; }
  .tc-edited { font-size: 11px; color: var(--muted); margin-left: 5px; user-select: none; }
  .tc-mark { background: var(--warn-bg); color: var(--ink); border-radius: 3px; padding: 0 2px; }
  .tc-mark.is-active { background: var(--accent); color: var(--accent-ink); }

  .tc-chip {
    display: inline-flex; align-items: baseline; gap: 4px; padding: 2px 7px; margin: 0 1px;
    border-radius: var(--r-sm); font-size: 12.5px; font-weight: 500; line-height: 1.35; vertical-align: baseline; text-decoration: none;
  }
  .tc-chip-mention { background: var(--accent-soft); color: var(--accent); }
  .tc-chip-ref {
    background: var(--surface-2); color: var(--ink); border: var(--border-w, 1px) solid var(--line-strong);
    transition: background-color var(--fast) var(--ease), border-color var(--fast) var(--ease), color var(--fast) var(--ease);
  }
  .tc-chip-ref:hover { background: var(--surface-hover); border-color: var(--accent); color: var(--ink); }
  .tc-chip-slug { font-family: var(--mono); font-size: 12px; color: var(--accent); }
  .tc-chip-sep { color: var(--muted); font-size: 11.5px; }
  .tc-chip-label { color: var(--ink); }
  .tc-chip-status { font-size: 10.5px; font-weight: 500; color: var(--muted); padding-left: 4px; border-left: var(--border-w, 1px) solid var(--line-strong); }

  .tc-edit-box { margin-top: 3px; display: flex; flex-direction: column; gap: 6px; }
  .tc-edit-input {
    width: 100%; min-height: 36px; max-height: 160px; resize: none; padding: 7px 10px;
    border: 1px solid var(--accent); border-radius: var(--r-sm); background: var(--surface); color: var(--ink);
    font: inherit; font-size: 13.5px; line-height: 1.48; box-shadow: 0 0 0 3px var(--ring); outline: none;
  }
  .tc-edit-hints { display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--muted); }
  .tc-edit-action { font-size: 11.5px; font-weight: 500; padding: 2px 8px; border-radius: var(--r-sm); transition: background-color var(--fast) var(--ease); }
  .tc-edit-save { background: var(--accent); color: var(--accent-ink); }
  .tc-edit-cancel { color: var(--muted); }
  .tc-edit-cancel:hover { background: var(--surface-hover); color: var(--ink); }

  .tc-attachments { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 7px; }
  .tc-img-card {
    position: relative; display: block; max-width: 280px; min-width: 120px; min-height: 84px;
    border-radius: var(--r-md); border: var(--border-w, 1px) solid var(--line); background: var(--surface-2);
    overflow: hidden; padding: 0; transition: transform var(--fast) var(--ease), border-color var(--fast) var(--ease);
  }
  .tc-img-card:hover { border-color: var(--line-strong); transform: translateY(-1px); }
  .tc-img-el { display: block; max-width: 280px; max-height: 200px; width: auto; height: auto; object-fit: cover; }
  .tc-img-placeholder { display: flex; align-items: center; justify-content: center; gap: 6px; width: 180px; height: 108px; font-size: 12px; color: var(--muted); }
  .tc-file-card {
    display: inline-flex; align-items: center; gap: 10px; max-width: 300px; padding: 8px 10px;
    border-radius: var(--r-md); border: var(--border-w, 1px) solid var(--line); background: var(--surface);
    box-shadow: var(--shadow-sm); transition: border-color var(--fast) var(--ease), background-color var(--fast) var(--ease);
  }
  .tc-file-card:hover { border-color: var(--line-strong); }
  .tc-file-badge {
    display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px;
    border-radius: var(--r-sm); background: var(--surface-2); color: var(--ink-2); flex-shrink: 0;
  }
  .tc-file-info { min-width: 0; flex: 1; }
  .tc-file-name { font-size: 12.5px; font-weight: 500; color: var(--ink); }
  .tc-file-meta { font-size: 11px; color: var(--muted); display: flex; align-items: center; gap: 5px; }
  .tc-file-dl { width: 28px; height: 28px; color: var(--muted); }
  .tc-file-dl:hover { background: var(--surface-2); color: var(--ink); }

  .tc-reactions { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 6px; }
  .tc-react-pill {
    position: relative; display: inline-flex; align-items: center; gap: 4px; height: 23px; padding: 0 7px;
    border-radius: var(--r-pill); border: 1px solid var(--line); background: var(--surface);
    font-size: 12px; color: var(--ink-2);
    transition: border-color var(--fast) var(--ease), background-color var(--fast) var(--ease), transform var(--fast) var(--ease);
  }
  .tc-react-pill:hover { border-color: var(--line-strong); background: var(--surface-2); }
  .tc-react-pill:active { transform: scale(0.95); }
  .tc-react-pill.is-mine { border-color: var(--accent); background: var(--accent-soft); color: var(--ink); }
  .tc-react-count { font-size: 11px; font-weight: 500; }
  .tc-react-tip {
    position: absolute; left: 50%; bottom: calc(100% + 6px); transform: translateX(-50%) translateY(2px);
    padding: 4px 8px; border-radius: var(--r-sm); background: var(--ink); color: var(--surface);
    font-size: 11px; font-weight: 500; white-space: nowrap; pointer-events: none; opacity: 0;
    box-shadow: var(--shadow-md); transition: opacity var(--fast) var(--ease), transform var(--fast) var(--ease); z-index: 20;
  }
  .tc-react-pill:hover .tc-react-tip, .tc-react-pill:focus-visible .tc-react-tip { opacity: 1; transform: translateX(-50%) translateY(0); }

  .tc-rail {
    position: absolute; top: -14px; right: 14px; display: inline-flex; align-items: center; gap: 1px;
    padding: 2px; border-radius: var(--r-md); border: 1px solid var(--line-strong); background: var(--surface);
    box-shadow: var(--shadow-md), var(--bevel); opacity: 0; pointer-events: none; transform: translateY(2px);
    transition: opacity var(--fast) var(--ease), transform var(--fast) var(--ease); z-index: 10;
  }
  .tc-msg:hover .tc-rail, .tc-msg:focus-within .tc-rail { opacity: 1; pointer-events: auto; transform: translateY(0); }
  .tc-msg.is-editing .tc-rail { display: none; }
  .tc-rail-btn { width: 26px; height: 26px; color: var(--ink-2); font-size: 13px; }
  .tc-rail-btn:hover { background: var(--surface-2); color: var(--ink); }
  .tc-rail-btn.is-danger:hover { background: var(--danger-bg); color: var(--danger); }
  .tc-rail-btn.is-copied { color: var(--ok); }
  .tc-rail-sep { width: 1px; height: 15px; background: var(--line); margin: 0 2px; }

  .tc-new-pill, .tc-toast {
    position: absolute; left: 50%; display: inline-flex; align-items: center; border-radius: var(--r-pill);
    background: var(--ink); color: var(--surface); opacity: 0; pointer-events: none;
    transition: opacity var(--fast) var(--ease), transform var(--fast) var(--ease);
  }
  .tc-new-pill { bottom: 10px; transform: translateX(-50%) translateY(8px); gap: 5px; padding: 5px 12px; font-size: 12px; font-weight: 500; box-shadow: var(--shadow-md); z-index: 8; }
  .tc-toast { bottom: 64px; transform: translateX(-50%) translateY(10px); gap: 10px; padding: 7px 12px; font-size: 12.5px; box-shadow: var(--shadow-lg); z-index: 25; }
  .tc-new-pill.is-visible, .tc-toast.is-visible { opacity: 1; pointer-events: auto; transform: translateX(-50%) translateY(0); }
  .tc-toast-undo { display: inline-flex; align-items: center; gap: 4px; font-weight: 600; color: var(--accent); padding: 2px 6px; border-radius: var(--r-sm); }
  .tc-toast-undo:hover { text-decoration: underline; }

  .tc-typing-bar {
    height: 22px; padding: 0 18px; display: flex; align-items: center; gap: 7px;
    font-size: 11.5px; color: var(--muted); flex-shrink: 0; user-select: none;
  }
  .tc-typing-content { display: inline-flex; align-items: center; gap: 6px; opacity: 0; transition: opacity var(--fast) var(--ease); }
  .tc-typing-content.is-visible { opacity: 1; }
  .tc-dots { display: inline-flex; align-items: center; gap: 2.5px; }
  .tc-dot { width: 4px; height: 4px; border-radius: 50%; background: var(--muted); animation: tc-wave 1.15s infinite ease-in-out; }
  .tc-dot:nth-child(2) { animation-delay: 0.15s; }
  .tc-dot:nth-child(3) { animation-delay: 0.3s; }
  @keyframes tc-wave { 0%, 60%, 100% { transform: translateY(0); opacity: 0.45; } 30% { transform: translateY(-3px); opacity: 1; } }

  .tc-composer-dock { position: relative; padding: 0 14px 12px; flex-shrink: 0; background: var(--surface); }
  .tc-trigger-popover {
    position: absolute; left: 14px; right: 14px; bottom: calc(100% + 4px); display: none; flex-direction: column;
    max-height: 268px; border-radius: var(--r-md); border: var(--border-w, 1px) solid var(--line-strong);
    background: var(--surface); box-shadow: var(--shadow-lg), var(--bevel); overflow: hidden; z-index: 24;
  }
  .tc-trigger-popover.is-open { display: flex; }
  .tc-trigger-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 6px 10px;
    border-bottom: var(--border-w, 1px) solid var(--line); background: var(--surface-2);
    font-size: 11px; font-weight: 600; letter-spacing: 0.03em; text-transform: uppercase; color: var(--muted); user-select: none;
  }
  .tc-trigger-hint { font-family: var(--mono); font-size: 10px; font-weight: 500; letter-spacing: 0; text-transform: none; color: var(--muted); }
  .tc-trigger-list { overflow-y: auto; padding: 4px; display: flex; flex-direction: column; gap: 1px; }
  .tc-trigger-item {
    display: flex; align-items: center; gap: 9px; width: 100%; padding: 7px 8px;
    border-radius: var(--r-sm); text-align: left; color: var(--ink); transition: background-color var(--fast) var(--ease);
  }
  .tc-trigger-item:hover, .tc-trigger-item.is-active { background: var(--surface-2); }
  .tc-trigger-item.is-active { box-shadow: inset 0 0 0 var(--border-w, 1px) var(--line); }
  .tc-prov-avatar {
    width: 22px; height: 22px; border-radius: var(--r-pill, 999px);
    display: inline-flex; align-items: center; justify-content: center;
    font-size: 9.5px; font-weight: 600; color: #fff; flex-shrink: 0;
  }
  .tc-prov-glyph {
    width: 22px; height: 22px; border-radius: var(--r-sm); border: var(--border-w, 1px) solid var(--line);
    background: var(--surface); color: var(--ink-2); display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
  }
  .tc-prov-main { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 1px; }
  .tc-prov-title { font-size: 13px; font-weight: 500; color: var(--ink); }
  .tc-prov-sub { font-size: 11.5px; color: var(--muted); }
  .tc-prov-tag {
    font-family: var(--mono); font-size: 10.5px; font-weight: 500; color: var(--muted); padding: 1px 6px;
    border-radius: var(--r-pill); border: var(--border-w, 1px) solid var(--line); background: var(--surface); white-space: nowrap; flex-shrink: 0;
  }

  .tc-notice, .tc-reply-banner {
    display: none; align-items: center; justify-content: space-between; gap: 8px;
    margin-bottom: 6px; padding: 6px 10px; font-size: 12px;
  }
  .tc-notice { border-radius: var(--r-sm); background: var(--danger-bg); color: var(--danger); font-weight: 500; }
  .tc-notice.is-info { background: var(--surface-2); color: var(--ink); border: var(--border-w, 1px) solid var(--line); }
  .tc-reply-banner { border-left: 2px solid var(--accent); border-radius: 0 var(--r-sm) var(--r-sm) 0; background: var(--surface-2); }
  .tc-notice.is-visible, .tc-reply-banner.is-visible { display: flex; }
  .tc-reply-info { display: flex; align-items: baseline; gap: 6px; min-width: 0; flex: 1; }
  .tc-reply-label { color: var(--muted); white-space: nowrap; }
  .tc-reply-author { font-weight: 600; color: var(--ink); white-space: nowrap; }
  .tc-reply-snippet { color: var(--muted); min-width: 0; }

  .tc-draft-tray { display: none; flex-wrap: wrap; gap: 7px; margin-bottom: 7px; }
  .tc-draft-tray.has-items { display: flex; }
  .tc-draft-chip {
    display: inline-flex; align-items: center; gap: 7px; max-width: 220px; padding: 4px 6px 4px 4px;
    border-radius: var(--r-sm); border: 1px solid var(--line-strong); background: var(--surface-2); font-size: 12px;
  }
  .tc-draft-thumb { width: 30px; height: 30px; border-radius: 4px; object-fit: cover; flex-shrink: 0; }
  .tc-draft-ext {
    display: inline-flex; align-items: center; justify-content: center; min-width: 30px; height: 30px; padding: 0 5px;
    border-radius: 4px; background: var(--surface); border: 1px solid var(--line);
    font-size: 9.5px; font-weight: 600; letter-spacing: 0.03em; color: var(--ink-2); flex-shrink: 0;
  }
  .tc-draft-meta { min-width: 0; flex: 1; }
  .tc-draft-name { font-size: 11.5px; font-weight: 500; color: var(--ink); }
  .tc-draft-size { font-size: 10.5px; color: var(--muted); }
  .tc-draft-remove { width: 20px; height: 20px; color: var(--muted); }
  .tc-draft-remove:hover { background: var(--surface-hover); color: var(--ink); }

  .tc-composer-box {
    display: flex; align-items: flex-end; gap: 6px; padding: 6px 8px;
    border-radius: var(--r-md); border: var(--border-w, 1px) solid var(--line-strong); background: var(--surface-2);
    transition: border-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease), background-color var(--fast) var(--ease);
  }
  .tc-composer-box:focus-within { background: var(--surface); border-color: var(--accent); box-shadow: 0 0 0 3px var(--ring); }
  .tc-attach-btn { width: 30px; height: 30px; color: var(--muted); }
  .tc-attach-btn:hover { background: var(--surface-hover); color: var(--ink); }
  .tc-input {
    flex: 1; min-width: 0; max-height: 132px; border: none; background: transparent; color: var(--ink);
    font: inherit; font-size: 13.5px; line-height: 1.48; padding: 5px 2px; resize: none; outline: none; overflow-y: auto;
  }
  .tc-input::placeholder { color: var(--muted); }
  .tc-input:focus-visible { outline: none; }
  .tc-send-btn { width: 30px; height: 30px; background: var(--accent); color: var(--accent-ink); }
  .tc-send-btn:hover:not(:disabled) { filter: brightness(1.06); }
  .tc-send-btn:active:not(:disabled) { transform: scale(0.95); }
  .tc-send-btn:disabled { background: var(--surface-hover); color: var(--muted); opacity: 0.6; cursor: default; }
  .tc-file-input { display: none; }

  .tc-drop-overlay {
    position: absolute; inset: 10px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px;
    border-radius: var(--r-md); border: 2px dashed var(--accent);
    background: color-mix(in srgb, var(--surface) 88%, transparent); backdrop-filter: blur(4px);
    color: var(--ink); font-size: 14px; font-weight: 500; opacity: 0; pointer-events: none;
    transition: opacity var(--fast) var(--ease); z-index: 30;
  }
  .tc-drop-overlay.is-visible { opacity: 1; }
  .tc-drop-sub { font-size: 12px; font-weight: 400; color: var(--muted); }

  .tc-lightbox {
    position: fixed; inset: 0; display: none; align-items: center; justify-content: center; padding: 24px;
    background: rgba(12, 11, 10, 0.82); backdrop-filter: blur(6px); z-index: 9999;
  }
  .tc-lightbox.is-open { display: flex; }
  .tc-lightbox-card {
    display: flex; flex-direction: column; max-width: min(92vw, 900px); max-height: 90vh;
    border-radius: var(--r-lg); background: var(--surface); border: 1px solid var(--line-strong);
    box-shadow: var(--shadow-lg); overflow: hidden;
  }
  .tc-lightbox-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 10px 14px; border-bottom: 1px solid var(--line);
  }
  .tc-lightbox-meta { display: flex; align-items: baseline; gap: 8px; min-width: 0; }
  .tc-lightbox-name { font-size: 13px; font-weight: 600; color: var(--ink); }
  .tc-lightbox-size { font-size: 11.5px; color: var(--muted); white-space: nowrap; }
  .tc-lightbox-actions { display: inline-flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .tc-lightbox-dl {
    display: inline-flex; align-items: center; gap: 5px; height: 28px; padding: 0 10px;
    border-radius: var(--r-sm); border: 1px solid var(--line-strong); background: var(--surface-2);
    font-size: 12px; font-weight: 500; color: var(--ink);
  }
  .tc-lightbox-dl:hover { background: var(--surface-hover); }
  .tc-lightbox-stage { display: flex; align-items: center; justify-content: center; padding: 16px; background: var(--bg); overflow: auto; }
  .tc-lightbox-img { display: block; max-width: 100%; max-height: 74vh; border-radius: var(--r-sm); object-fit: contain; }
`;

export class TwentyChat extends HTMLElement {
  static get observedAttributes() {
    return ["room", "topic"];
  }

  constructor() {
    super();
    this.attachShadow({ mode: "open" });

    this._initialized = false;
    this._messages = [];
    this._pendingAttachments = [];
    this._replyTo = null;
    this._viewMode = { kind: "stream" }; // { kind: "stream" } | { kind: "editing", msgId } | { kind: "search", query, matchTotal, activeIndex }
    this._overlay = { kind: "none" }; // { kind: "none" } | { kind: "lightbox", data } | { kind: "drop" }
    this._unseenCount = 0;
    this._sending = false;
    this._dragDepth = 0;
    this._lastTypingPing = 0;
    this._undoState = null;
    this._noticeTimer = null;
    this._loadSeq = 0;
    this._triggerSeq = 0;
    this._triggerState = null;
    this._registeredProviders = [];
    this._slottedProviders = [];
    this._unsubs = [];
    this._el = {};

    this._onHostKeyDown = this._onHostKeyDown.bind(this);
    this._onGlobalKeyDown = this._onGlobalKeyDown.bind(this);
    this._onWindowDragClear = this._onWindowDragClear.bind(this);
  }

  get room() {
    return safeCollectionRoom(this.getAttribute("room") || DEFAULT_ROOM);
  }

  get topic() {
    return this.getAttribute("topic") || DEFAULT_TOPIC;
  }

  get _collection() {
    return `chat-${this.room}`;
  }

  connectedCallback() {
    if (!this._initialized) {
      this._buildShell();
      this._bindEvents();
      this._initialized = true;
    }

    this._syncHeaderMeta();
    this._subscribeStore();
    window.addEventListener("keydown", this._onGlobalKeyDown);
    window.addEventListener("dragend", this._onWindowDragClear);
    window.addEventListener("drop", this._onWindowDragClear);
    this._loadMessages();
  }

  disconnectedCallback() {
    for (const unsub of this._unsubs) unsub();
    this._unsubs = [];
    window.removeEventListener("keydown", this._onGlobalKeyDown);
    window.removeEventListener("dragend", this._onWindowDragClear);
    window.removeEventListener("drop", this._onWindowDragClear);
    this._resetRoomState();
    store.setTyping(this.room, false);
  }

  attributeChangedCallback(name, oldVal, newVal) {
    if (!this._initialized || oldVal === newVal) return;
    if (name === "room" || name === "topic") {
      this._syncHeaderMeta();
      if (name === "room") {
        store.setTyping(safeCollectionRoom(oldVal || DEFAULT_ROOM), false);
        this._messages = [];
        this._resetRoomState();
        this._loadMessages();
      }
    }
  }

  _resetRoomState() {
    this._loadSeq += 1;

    if (this._undoState?.timer) clearTimeout(this._undoState.timer);
    this._undoState = null;
    this._el.toast?.classList.remove("is-visible");

    for (const item of this._pendingAttachments) {
      if (typeof item.previewUrl === "string" && item.previewUrl.startsWith("blob:")) {
        URL.revokeObjectURL(item.previewUrl);
      }
    }
    this._pendingAttachments = [];
    if (this._el.draftTray) this._renderDraftTray();

    this._replyTo = null;
    if (this._el.replyBanner) this._renderReplyBanner();

    this._closeTriggerPopover();
    this._setViewMode({ kind: "stream" }, { focus: false, render: false });
    this._setOverlay({ kind: "none" });

    this._unseenCount = 0;
    if (this._el.newPill) this._renderNewPill();
    this._clearNotice();
    this._lastTypingPing = 0;
    if (this._el.sendBtn) this._updateSendState();
  }

  _setViewMode(next, { focus = true, render = true } = {}) {
    const prevKind = this._viewMode.kind;
    this._viewMode = next;

    const isSearch = next.kind === "search";
    if (this._el.searchWrap) {
      this._el.searchWrap.classList.toggle("is-open", isSearch);
      this._el.searchWrap.setAttribute("aria-hidden", String(!isSearch));
      this._el.searchToggle.classList.toggle("is-active", isSearch);
      if (!isSearch && this._el.searchInput.value) {
        this._el.searchInput.value = "";
      }
    }

    if (render) {
      this._renderMessages({ preserveScroll: true });
    }

    if (focus) {
      if (isSearch) {
        this._el.searchInput?.focus();
        this._el.searchInput?.select();
      } else if (prevKind === "search") {
        this._el.input?.focus();
      }
    }
  }

  _setOverlay(next) {
    this._overlay = next;
    if (next.kind !== "drop") {
      this._dragDepth = 0;
    }
    this._el.dropOverlay?.classList.toggle("is-visible", next.kind === "drop");

    const isLightbox = next.kind === "lightbox";
    if (this._el.lightbox) {
      this._el.lightbox.classList.toggle("is-open", isLightbox);
      if (isLightbox) {
        this._el.lightboxName.textContent = next.data.name;
        this._el.lightboxSize.textContent = formatBytes(next.data.size);
        this._el.lightboxImg.src = next.data.dataUrl;
        this._el.lightboxImg.alt = next.data.name;
        this._el.lightboxClose.focus();
      } else {
        this._el.lightboxImg.removeAttribute("src");
      }
    }
  }

  focusComposer() {
    if (this._el.input) this._el.input.focus();
  }

  registerProvider(provider) {
    if (!isTriggerProvider(provider)) return () => {};
    if (!this._registeredProviders.includes(provider)) {
      this._registeredProviders.push(provider);
    }
    return () => {
      this._registeredProviders = this._registeredProviders.filter((p) => p !== provider);
    };
  }

  replaceTriggerToken(replacement, { keepOpen = false } = {}) {
    const input = this._el.input;
    if (!input) return;
    const state = this._triggerState;
    const val = input.value;
    const start = state ? state.start : input.selectionStart ?? val.length;
    const end = state ? state.end : input.selectionEnd ?? val.length;
    const nextValue = `${val.slice(0, start)}${replacement}${val.slice(end)}`;
    const nextCursor = start + replacement.length;

    input.value = nextValue;
    input.focus();
    input.setSelectionRange(nextCursor, nextCursor);
    this._autoResizeTextarea(input, 132);
    this._updateSendState();

    if (keepOpen) {
      this._evaluateTrigger();
    } else {
      this._closeTriggerPopover();
    }
  }

  clearTriggerToken() {
    const input = this._el.input;
    if (!input) return;
    const state = this._triggerState;
    if (!state) {
      this._closeTriggerPopover();
      return;
    }
    const val = input.value;
    const nextValue = `${val.slice(0, state.start)}${val.slice(state.end)}`.trimStart();
    input.value = nextValue;
    input.focus();
    const pos = Math.min(state.start, nextValue.length);
    input.setSelectionRange(pos, pos);
    this._autoResizeTextarea(input, 132);
    this._updateSendState();
    this._closeTriggerPopover();
  }

  openFilePicker() {
    if (this._el.fileInput) this._el.fileInput.click();
  }

  exportTranscript() {
    const payload = {
      room: this.room,
      topic: this.topic,
      exportedAt: new Date().toISOString(),
      messages: this._messages,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    triggerDownload(url, `twenty-chat-${this.room}.json`);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    this.showNotice(`Exported ${this._messages.length} messages from #${this.room}.`, { tone: "info" });
  }

  showNotice(message, { tone = "danger" } = {}) {
    this._showNotice(message, { tone });
  }

  async postAssistantMessage(text, { authorName = "AI", authorRole = "Assistant" } = {}) {
    const cleanText = String(text || "").trim();
    if (!cleanText) return;
    const targetRoom = this.room;
    const msg = {
      id: makeMessageId(),
      room: targetRoom,
      authorId: "ai-assistant",
      authorName,
      authorRole,
      authorColor: sanitizeColor(null, authorName),
      text: cleanText,
      createdAt: Date.now(),
      editedAt: null,
      replyTo: null,
      reactions: {},
      attachments: [],
    };
    this._messages.push(msg);
    this._unseenCount = 0;
    this._renderNewPill();
    this._renderMessages({ scrollToBottom: true });
    await this._persistMessage(msg, `chat-${targetRoom}`);
    store.broadcast("chat", { room: targetRoom, action: "upsert", message: msg });
  }

  _buildShell() {
    this.shadowRoot.innerHTML = `
      <style>${CHAT_STYLES}</style>
      <header class="tc-header">
        <div class="tc-header-left">
          <div class="tc-room"><span class="tc-room-hash">#</span><span class="tc-room-name"></span></div>
          <div class="tc-topic"></div>
        </div>
        <div class="tc-header-right">
          <twenty-presence></twenty-presence>
          <button type="button" class="tc-icon-btn tc-search-toggle" aria-label="Search messages" title="Search (⌘F)">
            ${icons.search(14)}
          </button>
        </div>
      </header>

      <div class="tc-search-wrap" aria-hidden="true">
        <div class="tc-search-inner">
          <div class="tc-search-bar">
            <span class="tc-search-icon">${icons.search(13)}</span>
            <input id="tc-search-input" name="chat-search" type="text" class="tc-search-input" placeholder="Search messages…" autocomplete="off" spellcheck="false" aria-label="Search messages" />
            <span class="tc-search-count tabular-nums"></span>
            <div class="tc-search-nav">
              <button type="button" class="tc-search-btn tc-search-prev" aria-label="Previous match" title="Previous (Shift+Enter)">
                ${icons.chevronUp(13)}
              </button>
              <button type="button" class="tc-search-btn tc-search-next" aria-label="Next match" title="Next (Enter)">
                ${icons.chevronDown(13)}
              </button>
              <button type="button" class="tc-search-btn tc-search-close" aria-label="Close search" title="Close (Esc)">
                ${icons.x(13)}
              </button>
            </div>
          </div>
        </div>
      </div>

      <div class="tc-body-wrap">
        <div class="tc-viewport" role="log" aria-live="polite" aria-label="Chat messages">
          <div class="tc-stream"></div>
        </div>
        <button type="button" class="tc-new-pill" aria-label="Jump to latest messages"></button>
      </div>

      <div class="tc-typing-bar" aria-live="polite">
        <div class="tc-typing-content">
          <span class="tc-dots" aria-hidden="true">
            <span class="tc-dot"></span>
            <span class="tc-dot"></span>
            <span class="tc-dot"></span>
          </span>
          <span class="tc-typing-text"></span>
        </div>
      </div>

      <div class="tc-composer-dock">
        <div class="tc-trigger-popover" role="listbox" aria-label="Suggestions">
          <div class="tc-trigger-head">
            <span class="tc-trigger-label"></span>
            <span class="tc-trigger-hint">↑↓ · ↵ · Esc</span>
          </div>
          <div class="tc-trigger-list"></div>
        </div>

        <div class="tc-notice" role="status">
          <span class="tc-notice-text"></span>
          <button type="button" class="tc-draft-remove tc-notice-close" aria-label="Dismiss notice">${icons.x(12)}</button>
        </div>

        <div class="tc-reply-banner">
          <div class="tc-reply-info">
            <span class="tc-reply-label">Replying to</span>
            <span class="tc-reply-author"></span>
            <span class="tc-reply-snippet"></span>
          </div>
          <button type="button" class="tc-draft-remove tc-reply-dismiss" aria-label="Cancel reply">${icons.x(12)}</button>
        </div>

        <div class="tc-draft-tray"></div>

        <div class="tc-composer-box">
          <input id="tc-file-input" name="chat-attachments" type="file" class="tc-file-input" multiple aria-label="Attach files" />
          <button type="button" class="tc-attach-btn" aria-label="Attach files" title="Attach files">
            ${icons.paperclip(15)}
          </button>
          <textarea id="tc-composer-input" name="chat-message" class="tc-input" rows="1" placeholder="Message #studio…" aria-label="Message input"></textarea>
          <button type="button" class="tc-send-btn" aria-label="Send message" title="Send (Enter)" disabled>
            ${icons.send(14)}
          </button>
        </div>
      </div>

      <div class="tc-drop-overlay" aria-hidden="true">
        ${icons.paperclip(22)}
        <div>Drop files to attach</div>
        <div class="tc-drop-sub">Images or documents up to 4 MB</div>
      </div>

      <div class="tc-toast" role="status" aria-live="polite">
        <span>Message deleted</span>
        <button type="button" class="tc-toast-undo">${icons.undo(13)} Undo</button>
      </div>

      <div class="tc-lightbox" role="dialog" aria-modal="true" aria-label="Image preview">
        <div class="tc-lightbox-card">
          <div class="tc-lightbox-bar">
            <div class="tc-lightbox-meta">
              <span class="tc-lightbox-name"></span>
              <span class="tc-lightbox-size tabular-nums"></span>
            </div>
            <div class="tc-lightbox-actions">
              <button type="button" class="tc-lightbox-dl">${icons.download(13)} Download</button>
              <button type="button" class="tc-icon-btn tc-lightbox-close" aria-label="Close preview">${icons.x(15)}</button>
            </div>
          </div>
          <div class="tc-lightbox-stage">
            <img class="tc-lightbox-img" alt="" />
          </div>
        </div>
      </div>

      <slot name="providers" hidden></slot>
    `;

    const q = (sel) => this.shadowRoot.querySelector(sel);
    this._el = {
      providersSlot: q('slot[name="providers"]'),
      triggerPopover: q(".tc-trigger-popover"),
      triggerLabel: q(".tc-trigger-label"),
      triggerList: q(".tc-trigger-list"),
      roomName: q(".tc-room-name"),
      topic: q(".tc-topic"),
      presence: q("twenty-presence"),
      searchToggle: q(".tc-search-toggle"),
      searchWrap: q(".tc-search-wrap"),
      searchInput: q(".tc-search-input"),
      searchCount: q(".tc-search-count"),
      searchPrev: q(".tc-search-prev"),
      searchNext: q(".tc-search-next"),
      searchClose: q(".tc-search-close"),
      viewport: q(".tc-viewport"),
      stream: q(".tc-stream"),
      newPill: q(".tc-new-pill"),
      typingContent: q(".tc-typing-content"),
      typingText: q(".tc-typing-text"),
      notice: q(".tc-notice"),
      noticeText: q(".tc-notice-text"),
      noticeClose: q(".tc-notice-close"),
      replyBanner: q(".tc-reply-banner"),
      replyAuthor: q(".tc-reply-author"),
      replySnippet: q(".tc-reply-snippet"),
      replyDismiss: q(".tc-reply-dismiss"),
      draftTray: q(".tc-draft-tray"),
      fileInput: q(".tc-file-input"),
      attachBtn: q(".tc-attach-btn"),
      input: q(".tc-input"),
      sendBtn: q(".tc-send-btn"),
      dropOverlay: q(".tc-drop-overlay"),
      toast: q(".tc-toast"),
      toastUndo: q(".tc-toast-undo"),
      lightbox: q(".tc-lightbox"),
      lightboxName: q(".tc-lightbox-name"),
      lightboxSize: q(".tc-lightbox-size"),
      lightboxDl: q(".tc-lightbox-dl"),
      lightboxClose: q(".tc-lightbox-close"),
      lightboxImg: q(".tc-lightbox-img"),
    };
  }

  _syncHeaderMeta() {
    this._el.roomName.textContent = this.room;
    this._el.topic.textContent = this.topic;
    this._el.presence.setAttribute("room", this.room);
    this._el.input.placeholder = `Message #${this.room}…`;
  }

  _bindEvents() {
    const el = this._el;

    this.addEventListener("keydown", this._onHostKeyDown);

    // Search controls
    el.searchToggle.addEventListener("click", () => {
      if (this._viewMode.kind === "search") {
        this._setViewMode({ kind: "stream" });
      } else {
        this._openSearch();
      }
    });
    el.searchClose.addEventListener("click", () => this._setViewMode({ kind: "stream" }));
    el.searchInput.addEventListener("input", () => {
      const query = el.searchInput.value.trim();
      this._viewMode = {
        kind: "search",
        query,
        matchTotal: 0,
        activeIndex: query ? 0 : -1,
      };
      this._renderMessages({ preserveScroll: true });
      this._highlightActiveMatch();
    });
    el.searchInput.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        this._setViewMode({ kind: "stream" });
      } else if (e.key === "Enter") {
        e.preventDefault();
        this._stepSearch(e.shiftKey ? -1 : 1);
      }
    });
    el.searchPrev.addEventListener("click", () => this._stepSearch(-1));
    el.searchNext.addEventListener("click", () => this._stepSearch(1));

    // Viewport scroll discipline
    el.viewport.addEventListener("scroll", () => {
      if (this._isNearBottom() && this._unseenCount > 0) {
        this._unseenCount = 0;
        this._renderNewPill();
      }
    });
    el.newPill.addEventListener("click", () => {
      this._unseenCount = 0;
      this._renderNewPill();
      this._scrollToBottom(true);
    });

    // Delegated message stream interactions
    el.stream.addEventListener("click", (e) => this._onStreamClick(e));
    el.stream.addEventListener("keydown", (e) => this._onStreamKeyDown(e));
    el.stream.addEventListener("input", (e) => {
      if (e.target.classList.contains("tc-edit-input")) {
        this._autoResizeTextarea(e.target, 160);
      }
    });

    // Provider slot discovery
    if (el.providersSlot) {
      el.providersSlot.addEventListener("slotchange", () => this._collectSlottedProviders());
      this._collectSlottedProviders();
    }

    // Trigger popover interactions
    el.triggerList.addEventListener("mousedown", (e) => {
      if (e.target.closest(".tc-trigger-item")) e.preventDefault();
    });
    el.triggerList.addEventListener("click", (e) => {
      const btn = e.target.closest(".tc-trigger-item[data-idx]");
      if (!btn || !this._triggerState) return;
      const idx = Number(btn.dataset.idx);
      if (Number.isInteger(idx)) this._selectTriggerItem(idx);
    });
    el.triggerList.addEventListener("mousemove", (e) => {
      const btn = e.target.closest(".tc-trigger-item[data-idx]");
      if (!btn || !this._triggerState) return;
      const idx = Number(btn.dataset.idx);
      if (Number.isInteger(idx) && idx !== this._triggerState.activeIndex) {
        this._setTriggerActiveIndex(idx);
      }
    });

    // Composer
    el.input.addEventListener("input", () => {
      this._autoResizeTextarea(el.input, 132);
      this._updateSendState();
      this._pingTyping();
      this._evaluateTrigger();
    });
    el.input.addEventListener("click", () => this._evaluateTrigger());
    el.input.addEventListener("blur", () => this._closeTriggerPopover());
    el.input.addEventListener("keydown", (e) => this._onComposerKeyDown(e));
    el.input.addEventListener("paste", (e) => this._onComposerPaste(e));
    el.sendBtn.addEventListener("click", () => this._handleSend());

    // Attachments
    el.attachBtn.addEventListener("click", () => el.fileInput.click());
    el.fileInput.addEventListener("change", () => {
      if (el.fileInput.files?.length) {
        this._addDraftFiles(Array.from(el.fileInput.files));
      }
      el.fileInput.value = "";
    });
    el.draftTray.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-remove-draft]");
      if (!btn) return;
      const idx = Number(btn.dataset.removeDraft);
      if (Number.isInteger(idx) && idx >= 0 && idx < this._pendingAttachments.length) {
        const [removed] = this._pendingAttachments.splice(idx, 1);
        if (typeof removed?.previewUrl === "string" && removed.previewUrl.startsWith("blob:")) {
          URL.revokeObjectURL(removed.previewUrl);
        }
        this._renderDraftTray();
        this._updateSendState();
      }
    });

    // Reply & notice
    el.replyDismiss.addEventListener("click", () => {
      this._replyTo = null;
      this._renderReplyBanner();
    });
    el.noticeClose.addEventListener("click", () => this._clearNotice());

    // Drag and drop over entire chat frame
    this.addEventListener("dragenter", (e) => {
      if (!this._hasFiles(e)) return;
      e.preventDefault();
      this._dragDepth += 1;
      if (this._overlay.kind !== "drop") this._setOverlay({ kind: "drop" });
    });
    this.addEventListener("dragover", (e) => {
      if (!this._hasFiles(e)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    });
    this.addEventListener("dragleave", (e) => {
      if (!this._hasFiles(e)) return;
      this._dragDepth = Math.max(0, this._dragDepth - 1);
      if (this._dragDepth === 0 && this._overlay.kind === "drop") {
        this._setOverlay({ kind: "none" });
      }
    });
    this.addEventListener("dragend", this._onWindowDragClear);
    this.addEventListener("drop", (e) => {
      if (!this._hasFiles(e)) return;
      e.preventDefault();
      this._setOverlay({ kind: "none" });
      const files = Array.from(e.dataTransfer?.files || []);
      if (files.length > 0) this._addDraftFiles(files);
    });

    // Undo toast
    el.toastUndo.addEventListener("click", () => this._handleUndoDelete());

    // Lightbox
    el.lightboxClose.addEventListener("click", () => this._setOverlay({ kind: "none" }));
    el.lightbox.addEventListener("click", (e) => {
      if (e.target === el.lightbox) this._setOverlay({ kind: "none" });
    });
    el.lightboxDl.addEventListener("click", () => {
      if (this._overlay.kind === "lightbox") {
        triggerDownload(this._overlay.data.dataUrl, this._overlay.data.name);
      }
    });
  }

  _subscribeStore() {
    for (const unsub of this._unsubs) unsub();
    this._unsubs = [];

    this._unsubs.push(
      store.subscribe("typing", (payload) => {
        if (!payload || payload.room === null || payload.room === this.room) {
          this._renderTyping();
        }
      }),
    );

    this._unsubs.push(
      store.subscribe("me", (profile) => {
        if (!profile) return;
        let changed = false;
        const safeColor = sanitizeColor(profile.color, profile.id);
        for (const msg of this._messages) {
          if (msg.authorId === profile.id) {
            msg.authorName = profile.name;
            msg.authorRole = profile.role;
            msg.authorColor = safeColor;
            changed = true;
          }
          for (const voters of Object.values(msg.reactions)) {
            for (const v of voters) {
              if (v.id === profile.id && v.name !== profile.name) {
                v.name = profile.name;
                changed = true;
              }
            }
          }
        }
        if (changed) this._renderMessages({ preserveScroll: true });
      }),
    );

    this._unsubs.push(
      store.subscribe("chat", (payload) => {
        if (!payload || payload.room !== this.room) return;
        this._handleRemoteChatEvent(payload);
      }),
    );
  }

  _onHostKeyDown(e) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "f") {
      e.preventDefault();
      e.stopPropagation();
      this._openSearch();
      return;
    }

    if (e.key === "Escape") {
      if (this._overlay.kind === "lightbox") {
        e.preventDefault();
        this._setOverlay({ kind: "none" });
      } else if (this._triggerState) {
        e.preventDefault();
        this._closeTriggerPopover();
      } else if (this._viewMode.kind === "editing" || this._viewMode.kind === "search") {
        e.preventDefault();
        this._setViewMode({ kind: "stream" });
      }
    }
  }

  _onGlobalKeyDown(e) {
    if (e.key === "Escape" && this._overlay.kind === "lightbox") {
      e.preventDefault();
      this._setOverlay({ kind: "none" });
    }
  }

  _onWindowDragClear() {
    if (this._overlay.kind === "drop" || this._dragDepth > 0) {
      this._setOverlay({ kind: "none" });
    }
  }

  async _loadMessages() {
    const seq = ++this._loadSeq;
    const targetRoom = this.room;
    const targetCollection = this._collection;
    const db = getDb();
    let loaded = [];

    if (db) {
      try {
        const res = await db.list({ collection: targetCollection });
        if (seq !== this._loadSeq || !this.isConnected || this.room !== targetRoom) return;
        const items = Array.isArray(res?.items) ? res.items : [];
        loaded = items.map((item) => normalizeMessage(item?.value, item?.key)).filter(Boolean);
      } catch {
        // Expected: db may be unavailable in static preview; fall through to seed.
      }
    }

    if (seq !== this._loadSeq || !this.isConnected || this.room !== targetRoom) return;

    if (loaded.length === 0) {
      loaded = await this._seedInitialMessages(targetRoom, targetCollection);
      if (seq !== this._loadSeq || !this.isConnected || this.room !== targetRoom) return;
    }

    loaded.sort(compareMessages);
    this._messages = loaded;
    this._renderMessages({ scrollToBottom: true });
    this._renderTyping();
  }

  async _seedInitialMessages(targetRoom, targetCollection) {
    const now = Date.now();
    const yesterday = new Date(now);
    yesterday.setDate(yesterday.getDate() - 1);
    yesterday.setHours(16, 42, 0, 0);

    const specBytes = new TextEncoder().encode(SEED_SPEC_CONTENT);
    const specBase64 = bytesToBase64(specBytes);
    setCachedAttachment(
      SEED_SPEC_PATH,
      new Blob([specBytes], { type: "text/markdown" }),
      "text/markdown",
      specBytes.length,
    );

    const fs = getFs();
    if (fs) {
      fs.put({
        path: SEED_SPEC_PATH,
        content_type: "text/markdown",
        data_base64: specBase64,
      }).catch(() => {
        // Expected: fs grant may be read-only in preview.
      });
    }

    const me = store.getMe();
    const msg1Id = "seed-1-grace-tokens";
    const seedMessages = [
      {
        id: msg1Id,
        room: targetRoom,
        authorId: "grace",
        authorName: "Grace Hopper",
        authorRole: "Design",
        authorColor: "#4d7c5d",
        text: "Uploaded the updated Desert / Obsidian / Klein token sheet. Kept hairline borders at 9% ink so tables and chat cards stay calm without heavy dividers.",
        createdAt: yesterday.getTime(),
        editedAt: null,
        replyTo: null,
        reactions: {
          "✨": [
            { id: "alan", name: "Alan Turing" },
            { id: me.id, name: me.name },
          ],
          "👍": [{ id: me.id, name: me.name }],
        },
        attachments: [
          {
            path: SEED_SPEC_PATH,
            name: "studio-token-notes.md",
            content_type: "text/markdown",
            size_bytes: specBytes.length,
          },
        ],
      },
      {
        id: "seed-2-alan-sync",
        room: targetRoom,
        authorId: "alan",
        authorName: "Alan Turing",
        authorRole: "Systems",
        authorColor: "#2b4cc4",
        text: "BroadcastChannel presence and typing indicators are wired up across tabs. Switching your status in the header updates every open surface immediately.",
        createdAt: now - 24 * 60 * 1000,
        editedAt: null,
        replyTo: null,
        reactions: { "🔥": [{ id: "grace", name: "Grace Hopper" }] },
        attachments: [],
      },
      {
        id: "seed-3-alan-fs",
        room: targetRoom,
        authorId: "alan",
        authorName: "Alan Turing",
        authorRole: "Systems",
        authorColor: "#2b4cc4",
        text: "Drop a screenshot or paste from clipboard to attach images.",
        createdAt: now - 22 * 60 * 1000,
        editedAt: null,
        replyTo: null,
        reactions: {},
        attachments: [],
      },
      {
        id: "seed-4-ada-reply",
        room: targetRoom,
        authorId: me.id,
        authorName: me.name,
        authorRole: me.role,
        authorColor: sanitizeColor(me.color, me.id),
        text: "Feels crisp. The 9% ink borders read like real paper in Desert and stay subtle in Obsidian — ready to ship this component set.",
        createdAt: now - 14 * 60 * 1000,
        editedAt: null,
        replyTo: {
          id: msg1Id,
          authorName: "Grace Hopper",
          authorColor: "#4d7c5d",
          text: "Uploaded the updated Desert / Obsidian / Klein token sheet. Kept hairline borders at 9% ink so tables and chat cards stay calm without heavy dividers.",
        },
        reactions: {
          "👀": [{ id: "alan", name: "Alan Turing" }],
          "👍": [{ id: "grace", name: "Grace Hopper" }],
        },
        attachments: [],
      },
    ];

    const db = getDb();
    if (db) {
      await Promise.all(
        seedMessages.map((msg) =>
          db.put({ collection: targetCollection, key: msg.id, value: msg }).catch(() => {
            // Expected: db grant may be read-only in preview.
          }),
        ),
      );
    }

    return seedMessages;
  }

  async _persistMessage(msg, collection = this._collection) {
    const db = getDb();
    if (!db) return;
    try {
      await db.put({ collection, key: msg.id, value: msg });
    } catch {
      this._showNotice("Could not save message.");
    }
  }

  async _deletePersistedMessage(id, collection = this._collection) {
    const db = getDb();
    if (!db || typeof db.delete !== "function") return;
    try {
      await db.delete({ collection, key: id });
    } catch {
      // Expected: ignore transient delete error after optimistic removal.
    }
  }

  _handleRemoteChatEvent(payload) {
    const wasNearBottom = this._isNearBottom();

    if (payload.action === "upsert" && payload.message) {
      const incoming = normalizeMessage(payload.message);
      if (!incoming) return;
      const idx = this._messages.findIndex((m) => m.id === incoming.id);
      if (idx >= 0) {
        this._messages[idx] = incoming;
        this._renderMessages({ preserveScroll: true });
      } else {
        this._messages.push(incoming);
        this._messages.sort(compareMessages);
        if (wasNearBottom) {
          this._renderMessages({ scrollToBottom: true });
        } else {
          this._unseenCount += 1;
          this._renderMessages({ preserveScroll: true });
          this._renderNewPill();
        }
      }
      return;
    }

    if (payload.action === "delete" && payload.id) {
      const next = this._messages.filter((m) => m.id !== payload.id);
      if (next.length !== this._messages.length) {
        this._messages = next;
        if (this._viewMode.kind === "editing" && this._viewMode.msgId === payload.id) {
          this._viewMode = { kind: "stream" };
        }
        this._renderMessages({ preserveScroll: true });
      }
    }
  }

  _renderMessages({ scrollToBottom = false, preserveScroll = false } = {}) {
    const viewport = this._el.viewport;
    const prevScrollTop = viewport.scrollTop;
    const me = store.getMe();
    const query = this._viewMode.kind === "search" ? this._viewMode.query : "";
    const editingId = this._viewMode.kind === "editing" ? this._viewMode.msgId : null;
    const matchCounter = { count: 0 };

    if (this._messages.length === 0) {
      this._el.stream.innerHTML = `<div class="tc-empty">No messages in #${escapeHtml(this.room)} yet.</div>`;
      if (this._viewMode.kind === "search") {
        this._viewMode.matchTotal = 0;
      }
      this._updateSearchCounter();
      return;
    }

    const parts = [];
    const mentionRe = buildMentionRegex(this.room);
    let lastDay = null;
    let prevMsg = null;

    for (const msg of this._messages) {
      const currentDay = dayKey(msg.createdAt);
      if (currentDay !== lastDay) {
        parts.push(`
          <div class="tc-day-divider" role="separator">
            <span class="tc-day-line"></span>
            <span class="tc-day-label">${escapeHtml(formatDayLabel(msg.createdAt))}</span>
            <span class="tc-day-line"></span>
          </div>
        `);
        lastDay = currentDay;
        prevMsg = null;
      }

      const isGrouped =
        prevMsg &&
        prevMsg.authorId === msg.authorId &&
        msg.createdAt - prevMsg.createdAt <= GROUP_WINDOW_MS;

      parts.push(
        this._renderMessageHtml(msg, {
          isGrouped: Boolean(isGrouped),
          isOwn: msg.authorId === me.id,
          isEditing: editingId === msg.id,
          timeStr: formatTime(msg.createdAt),
          meId: me.id,
          query,
          matchCounter,
          mentionRe,
        }),
      );

      prevMsg = msg;
    }

    this._el.stream.innerHTML = parts.join("");
    if (this._viewMode.kind === "search") {
      this._viewMode.matchTotal = matchCounter.count;
    }
    this._updateSearchCounter();
    this._hydrateImages();

    if (editingId) {
      const editInput = this._el.stream.querySelector(".tc-edit-input");
      if (editInput) {
        this._autoResizeTextarea(editInput, 160);
        editInput.focus();
        const len = editInput.value.length;
        editInput.setSelectionRange(len, len);
      }
    }

    if (scrollToBottom) {
      this._scrollToBottom(false);
    } else if (preserveScroll) {
      viewport.scrollTop = prevScrollTop;
    }
  }

  _renderMessageHtml(msg, { isGrouped, isOwn, isEditing, timeStr, meId, query, matchCounter, mentionRe }) {
    const rowClasses = ["tc-msg", isGrouped ? "is-grouped" : "is-first"];
    if (isEditing) rowClasses.push("is-editing");

    const safeAuthorColor = sanitizeColor(msg.authorColor, msg.authorId);
    const gutterHtml = isGrouped
      ? `<span class="tc-gutter-time tabular-nums">${escapeHtml(timeStr)}</span>`
      : `<div class="tc-avatar" style="background:${safeAuthorColor}">${escapeHtml(initials(msg.authorName))}</div>`;

    const metaHtml = isGrouped
      ? ""
      : `
        <div class="tc-meta">
          <span class="tc-author">${escapeHtml(msg.authorName)}</span>
          <span class="tc-time tabular-nums">${escapeHtml(timeStr)}</span>
        </div>
      `;

    const quoteColor = msg.replyTo
      ? sanitizeColor(msg.replyTo.authorColor, msg.replyTo.authorName || msg.replyTo.id)
      : "";
    const quoteHtml = msg.replyTo
      ? `
        <button type="button" class="tc-quote" data-jump-id="${escapeHtml(msg.replyTo.id)}" style="border-left-color:${quoteColor}">
          <span class="tc-quote-author">${escapeHtml(msg.replyTo.authorName)}</span>
          <span class="tc-quote-text">${escapeHtml(formatSnippet(msg.replyTo.text))}</span>
        </button>
      `
      : "";

    let bodyHtml = "";
    if (isEditing) {
      const safeId = escapeHtml(msg.id);
      bodyHtml = `
        <div class="tc-edit-box">
          <textarea id="tc-edit-${safeId}" name="chat-edit-message" class="tc-edit-input" data-edit-id="${safeId}" rows="1" aria-label="Edit message">${escapeHtml(msg.text)}</textarea>
          <div class="tc-edit-hints">
            <button type="button" class="tc-edit-action tc-edit-save" data-edit-save="${safeId}">Save</button>
            <button type="button" class="tc-edit-action tc-edit-cancel" data-edit-cancel>Cancel</button>
            <span>Enter to save · Esc to cancel</span>
          </div>
        </div>
      `;
    } else if (msg.text) {
      const rendered = renderHighlightedText(msg.text, query, matchCounter, mentionRe);
      const editedTag = msg.editedAt ? `<span class="tc-edited">(edited)</span>` : "";
      bodyHtml = `<div class="tc-text">${rendered}${editedTag}</div>`;
    }

    const quickReactBtns = QUICK_REACTIONS.map((emoji) => {
      const safeEmoji = escapeHtml(emoji);
      return `<button type="button" class="tc-rail-btn" data-action="react" data-emoji="${safeEmoji}" title="React ${safeEmoji}" aria-label="React ${safeEmoji}">${safeEmoji}</button>`;
    }).join("");

    const ownBtns = isOwn
      ? `
        <button type="button" class="tc-rail-btn" data-action="edit" title="Edit" aria-label="Edit message">${icons.edit(14)}</button>
        <button type="button" class="tc-rail-btn is-danger" data-action="delete" title="Delete" aria-label="Delete message">${icons.trash(14)}</button>
      `
      : "";

    const railHtml = `
      <div class="tc-rail" role="toolbar" aria-label="Message actions">
        ${quickReactBtns}
        <span class="tc-rail-sep" aria-hidden="true"></span>
        <button type="button" class="tc-rail-btn" data-action="reply" title="Reply" aria-label="Reply">${icons.reply(14)}</button>
        <button type="button" class="tc-rail-btn" data-action="copy" title="Copy text" aria-label="Copy message">${icons.copy(14)}</button>
        ${ownBtns}
      </div>
    `;

    return `
      <article class="${rowClasses.join(" ")}" data-msg-id="${escapeHtml(msg.id)}">
        ${railHtml}
        <div class="tc-msg-grid">
          <div class="tc-gutter">${gutterHtml}</div>
          <div class="tc-msg-content">
            ${metaHtml}
            ${quoteHtml}
            ${bodyHtml}
            ${this._renderAttachmentsHtml(msg)}
            ${this._renderReactionsHtml(msg, meId)}
          </div>
        </div>
      </article>
    `;
  }

  _renderAttachmentsHtml(msg) {
    if (!msg.attachments || msg.attachments.length === 0) return "";
    const safeMsgId = escapeHtml(msg.id);
    const items = msg.attachments.map((att, idx) => {
      const safeName = escapeHtml(att.name);
      if (isImageType(att.content_type, att.name)) {
        const cached = getCachedAttachment(att.path);
        const safeSrc = cached ? safeImageUrl(cached.dataUrl) : "";
        const inner = safeSrc
          ? `<img class="tc-img-el" src="${escapeHtml(safeSrc)}" alt="${safeName}" />`
          : `<div class="tc-img-placeholder" data-lazy-img="${escapeHtml(att.path)}" data-att-name="${safeName}">${icons.image(15)}<span>Loading…</span></div>`;
        return `
          <button type="button" class="tc-img-card" data-open-lightbox="${safeMsgId}" data-att-index="${idx}" aria-label="View ${safeName}">
            ${inner}
          </button>
        `;
      }

      return `
        <div class="tc-file-card">
          <span class="tc-file-badge">${icons.file(15)}</span>
          <div class="tc-file-info">
            <div class="tc-file-name" title="${safeName}">${safeName}</div>
            <div class="tc-file-meta tabular-nums">
              <span>${escapeHtml(fileExtension(att.name))}</span>
              <span>·</span>
              <span>${escapeHtml(formatBytes(att.size_bytes))}</span>
            </div>
          </div>
          <button type="button" class="tc-file-dl" data-download-msg="${safeMsgId}" data-att-index="${idx}" title="Download ${safeName}" aria-label="Download ${safeName}">
            ${icons.download(14)}
          </button>
        </div>
      `;
    });

    return `<div class="tc-attachments">${items.join("")}</div>`;
  }

  _renderReactionsHtml(msg, meId) {
    const entries = Object.entries(msg.reactions || {}).filter(([, list]) => list.length > 0);
    if (entries.length === 0) return "";

    const pills = entries.map(([emoji, voters]) => {
      const isMine = voters.some((v) => v.id === meId);
      const safeEmoji = escapeHtml(emoji);
      const safeNames = escapeHtml(voters.map((v) => v.name).join(", "));
      return `
        <button type="button" class="tc-react-pill ${isMine ? "is-mine" : ""}" data-action="react" data-emoji="${safeEmoji}" title="${safeNames}" aria-label="${safeEmoji} ${voters.length} (${safeNames})">
          <span>${safeEmoji}</span>
          <span class="tc-react-count tabular-nums">${voters.length}</span>
          <span class="tc-react-tip" role="tooltip">${safeNames}</span>
        </button>
      `;
    });

    return `<div class="tc-reactions">${pills.join("")}</div>`;
  }

  _hydrateImages() {
    const placeholders = this._el.stream.querySelectorAll("[data-lazy-img]");
    for (const node of placeholders) {
      const path = node.dataset.lazyImg;
      const name = node.dataset.attName || "Image";
      if (!path) continue;
      fetchAttachmentData({ path, name }).then((entry) => {
        if (!node.isConnected) return;
        const safeSrc = entry ? safeImageUrl(entry.dataUrl) : "";
        if (!safeSrc) {
          node.innerHTML = `${icons.image(15)}<span>Unavailable</span>`;
          return;
        }
        const img = document.createElement("img");
        img.className = "tc-img-el";
        img.src = safeSrc;
        img.alt = name;
        node.replaceWith(img);
      });
    }
  }

  async _onStreamClick(e) {
    const jumpBtn = e.target.closest("[data-jump-id]");
    if (jumpBtn) {
      this._jumpToMessage(jumpBtn.dataset.jumpId);
      return;
    }

    const saveBtn = e.target.closest("[data-edit-save]");
    if (saveBtn) {
      this._commitInlineEdit(saveBtn.dataset.editSave);
      return;
    }

    if (e.target.closest("[data-edit-cancel]")) {
      this._setViewMode({ kind: "stream" });
      return;
    }

    const lightboxBtn = e.target.closest("[data-open-lightbox]");
    if (lightboxBtn) {
      const msg = this._messages.find((m) => m.id === lightboxBtn.dataset.openLightbox);
      const att = msg?.attachments?.[Number(lightboxBtn.dataset.attIndex)];
      if (att) this._openLightbox(att);
      return;
    }

    const dlBtn = e.target.closest("[data-download-msg]");
    if (dlBtn) {
      const msg = this._messages.find((m) => m.id === dlBtn.dataset.downloadMsg);
      const att = msg?.attachments?.[Number(dlBtn.dataset.attIndex)];
      if (att) this._downloadAttachment(att);
      return;
    }

    const actionBtn = e.target.closest("[data-action]");
    if (!actionBtn) return;
    const row = actionBtn.closest("[data-msg-id]");
    if (!row) return;
    const msg = this._messages.find((m) => m.id === row.dataset.msgId);
    if (!msg) return;

    const action = actionBtn.dataset.action;
    if (action === "react") {
      await this._toggleReaction(msg, actionBtn.dataset.emoji);
    } else if (action === "reply") {
      this._replyTo = {
        id: msg.id,
        authorName: msg.authorName,
        authorColor: sanitizeColor(msg.authorColor, msg.authorId),
        text: msg.text || msg.attachments[0]?.name || "Attachment",
      };
      this._renderReplyBanner();
      this._el.input.focus();
    } else if (action === "edit") {
      this._setViewMode({ kind: "editing", msgId: msg.id }, { focus: false });
    } else if (action === "copy") {
      this._copyMessage(msg, actionBtn);
    } else if (action === "delete") {
      await this._deleteMessage(msg);
    }
  }

  _onStreamKeyDown(e) {
    const editInput = e.target.closest(".tc-edit-input");
    if (!editInput) return;
    if (e.key === "Escape") {
      e.preventDefault();
      this._setViewMode({ kind: "stream" });
    } else if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      this._commitInlineEdit(editInput.dataset.editId);
    }
  }

  async _toggleReaction(msg, emoji) {
    if (!emoji) return;
    const me = store.getMe();
    const list = Array.isArray(msg.reactions[emoji]) ? [...msg.reactions[emoji]] : [];
    const existingIdx = list.findIndex((v) => v.id === me.id);
    if (existingIdx >= 0) {
      list.splice(existingIdx, 1);
    } else {
      list.push({ id: me.id, name: me.name });
    }

    if (list.length === 0) {
      delete msg.reactions[emoji];
    } else {
      msg.reactions[emoji] = list;
    }

    this._renderMessages({ preserveScroll: true });
    await this._persistMessage(msg);
    store.broadcast("chat", { room: this.room, action: "upsert", message: msg });
  }

  async _commitInlineEdit(id) {
    const editInput = this._el.stream.querySelector(`.tc-edit-input[data-edit-id="${CSS.escape(id)}"]`);
    if (!editInput) return;
    const nextText = editInput.value.trim();
    const msg = this._messages.find((m) => m.id === id);
    this._viewMode = { kind: "stream" };

    if (!msg || (!nextText && msg.attachments.length === 0) || nextText === msg.text) {
      this._renderMessages({ preserveScroll: true });
      return;
    }

    msg.text = nextText;
    msg.editedAt = Date.now();
    this._renderMessages({ preserveScroll: true });
    await this._persistMessage(msg);
    store.broadcast("chat", { room: this.room, action: "upsert", message: msg });
  }

  async _copyMessage(msg, btn) {
    const text = msg.text || msg.attachments.map((a) => a.name).join(", ");
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Expected: clipboard API may be restricted in non-secure origins.
    }
    btn.classList.add("is-copied");
    btn.innerHTML = icons.check(14);
    setTimeout(() => {
      if (!btn.isConnected) return;
      btn.classList.remove("is-copied");
      btn.innerHTML = icons.copy(14);
    }, 1400);
  }

  async _deleteMessage(msg) {
    if (this._undoState?.timer) clearTimeout(this._undoState.timer);

    const targetRoom = this.room;
    const targetCollection = this._collection;
    this._messages = this._messages.filter((m) => m.id !== msg.id);
    if (this._viewMode.kind === "editing" && this._viewMode.msgId === msg.id) {
      this._viewMode = { kind: "stream" };
    }
    this._renderMessages({ preserveScroll: true });

    const timer = setTimeout(() => {
      this._undoState = null;
      this._el.toast.classList.remove("is-visible");
    }, UNDO_TOAST_MS);

    this._undoState = { message: msg, room: targetRoom, collection: targetCollection, timer };
    this._el.toast.classList.add("is-visible");

    await this._deletePersistedMessage(msg.id, targetCollection);
    store.broadcast("chat", { room: targetRoom, action: "delete", id: msg.id });
  }

  async _handleUndoDelete() {
    if (!this._undoState) return;
    const { message, room, collection, timer } = this._undoState;
    clearTimeout(timer);
    this._undoState = null;
    this._el.toast.classList.remove("is-visible");

    if (room !== this.room) return;

    if (!this._messages.some((m) => m.id === message.id)) {
      this._messages.push(message);
      this._messages.sort(compareMessages);
      this._renderMessages({ preserveScroll: true });
    }
    await this._persistMessage(message, collection);
    store.broadcast("chat", { room, action: "upsert", message });
  }

  _jumpToMessage(id) {
    if (!id) return;
    const target = this._el.stream.querySelector(`[data-msg-id="${CSS.escape(id)}"]`);
    if (!target) return;
    target.scrollIntoView({ behavior: "smooth", block: "center" });
    target.classList.remove("is-pulse");
    // Force reflow so repeat clicks re-trigger pulse
    void target.offsetWidth;
    target.classList.add("is-pulse");
  }

  _collectSlottedProviders() {
    if (!this._el.providersSlot) return;
    const assigned = this._el.providersSlot.assignedElements({ flatten: true });
    this._slottedProviders = assigned.filter((el) => isTriggerProvider(el));
  }

  _allProviders() {
    const merged = [];
    const seen = new Set();
    for (const p of [...this._slottedProviders, ...this._registeredProviders]) {
      if (!seen.has(p)) {
        seen.add(p);
        merged.push(p);
      }
    }
    return merged;
  }

  _detectTriggerToken(providers) {
    const input = this._el.input;
    if (!input || providers.length === 0) return null;
    const cursor = input.selectionStart ?? input.value.length;
    if (cursor !== (input.selectionEnd ?? cursor)) return null;

    const before = input.value.slice(0, cursor);
    const triggers = new Set(providers.map((p) => p.trigger));

    if (triggers.has("/") && before.startsWith("/") && !before.includes("\n")) {
      return { trigger: "/", query: before.slice(1), start: 0, end: cursor };
    }

    if (triggers.has("#")) {
      const deepMatch = before.match(/(?:^|\s)(#[a-z0-9][a-z0-9_-]*\/[^\n]*)$/i);
      if (deepMatch) {
        const token = deepMatch[1];
        return { trigger: "#", query: token.slice(1), start: cursor - token.length, end: cursor };
      }
    }

    const tokenMatch = before.match(/(?:^|\s)([^\s]+)$/);
    if (!tokenMatch) return null;
    const token = tokenMatch[1];
    if (!triggers.has(token[0])) return null;

    return { trigger: token[0], query: token.slice(1), start: cursor - token.length, end: cursor };
  }

  async _evaluateTrigger() {
    const providers = this._allProviders();
    if (providers.length === 0) {
      this._closeTriggerPopover();
      return;
    }

    const detected = this._detectTriggerToken(providers);
    if (!detected) {
      this._closeTriggerPopover();
      return;
    }

    const seq = ++this._triggerSeq;
    const capabilities = await getCapabilities();
    if (seq !== this._triggerSeq) return;

    const provider = providers.find(
      (p) => p.trigger === detected.trigger && (typeof p.isAvailable !== "function" || p.isAvailable(capabilities)),
    );
    if (!provider) {
      this._closeTriggerPopover();
      return;
    }

    let items = [];
    try {
      const result = await provider.query(detected.query, { room: this.room, capabilities, host: this });
      items = Array.isArray(result) ? result : [];
    } catch {
      items = [];
    }

    if (seq !== this._triggerSeq) return;
    if (items.length === 0) {
      this._closeTriggerPopover();
      return;
    }

    this._triggerState = {
      provider,
      start: detected.start,
      end: detected.end,
      query: detected.query,
      items,
      activeIndex: 0,
    };
    this._renderTriggerPopover();
  }

  _renderTriggerPopover() {
    const state = this._triggerState;
    if (!state || !this._el.triggerPopover) return;

    this._el.triggerLabel.textContent = state.provider.label || "Suggestions";
    this._el.triggerList.innerHTML = state.items
      .map((item, idx) => {
        const active = idx === state.activeIndex ? " is-active" : "";
        return `
          <button type="button" class="tc-trigger-item${active}" role="option" aria-selected="${idx === state.activeIndex}" data-idx="${idx}">
            ${state.provider.renderItem(item)}
          </button>
        `;
      })
      .join("");

    this._el.triggerPopover.classList.add("is-open");
  }

  _setTriggerActiveIndex(nextIdx) {
    const state = this._triggerState;
    if (!state || state.items.length === 0) return;
    const count = state.items.length;
    state.activeIndex = ((nextIdx % count) + count) % count;

    const buttons = this._el.triggerList.querySelectorAll(".tc-trigger-item");
    buttons.forEach((btn, i) => {
      const isActive = i === state.activeIndex;
      btn.classList.toggle("is-active", isActive);
      btn.setAttribute("aria-selected", String(isActive));
      if (isActive) btn.scrollIntoView({ block: "nearest" });
    });
  }

  async _selectTriggerItem(idx) {
    const state = this._triggerState;
    if (!state) return;
    const item = state.items[idx];
    if (!item) return;
    await state.provider.onSelect(item, this);
  }

  _closeTriggerPopover() {
    this._triggerSeq += 1;
    this._triggerState = null;
    this._el.triggerPopover?.classList.remove("is-open");
    if (this._el.triggerList) this._el.triggerList.innerHTML = "";
  }

  _onComposerKeyDown(e) {
    if (this._triggerState && this._triggerState.items.length > 0) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        this._setTriggerActiveIndex(this._triggerState.activeIndex + 1);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        this._setTriggerActiveIndex(this._triggerState.activeIndex - 1);
        return;
      }
      if ((e.key === "Enter" && !e.shiftKey && !e.isComposing) || e.key === "Tab") {
        e.preventDefault();
        this._selectTriggerItem(this._triggerState.activeIndex);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        this._closeTriggerPopover();
        return;
      }
    }

    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      this._handleSend();
      return;
    }

    if (e.key === "ArrowUp" && this._el.input.value === "" && this._pendingAttachments.length === 0) {
      const me = store.getMe();
      for (let i = this._messages.length - 1; i >= 0; i -= 1) {
        if (this._messages[i].authorId === me.id) {
          e.preventDefault();
          this._setViewMode({ kind: "editing", msgId: this._messages[i].id }, { focus: false });
          break;
        }
      }
    }
  }

  _onComposerPaste(e) {
    const items = Array.from(e.clipboardData?.items || []);
    const files = [];
    for (const item of items) {
      if (item.kind === "file") {
        const file = item.getAsFile();
        if (file) files.push(file);
      }
    }
    if (files.length > 0) {
      e.preventDefault();
      this._addDraftFiles(files);
    }
  }

  async _addDraftFiles(files) {
    const rejected = [];
    const targetRoom = this.room;
    for (const file of files) {
      if (file.size > MAX_ATTACHMENT_BYTES) {
        rejected.push(file.name || "file");
        continue;
      }
      const isImg = isImageType(file.type, file.name);
      let previewUrl = null;
      if (isImg) {
        try {
          const rawUrl = await readFileAsDataUrl(file);
          previewUrl = safeImageUrl(rawUrl) || null;
        } catch {
          previewUrl = null;
        }
      }
      if (this.room !== targetRoom) return;
      this._pendingAttachments.push({
        file,
        name: file.name || (isImg ? `pasted-${Date.now()}.png` : "attachment"),
        type: sanitizeContentType(file.type),
        size: file.size,
        isImg,
        previewUrl,
      });
    }

    if (rejected.length > 0) {
      const label = rejected.length === 1 ? `${rejected[0]} exceeds` : `${rejected.length} files exceed`;
      this._showNotice(`${label} the 4 MB limit.`);
    }

    this._renderDraftTray();
    this._updateSendState();
  }

  _renderDraftTray() {
    const tray = this._el.draftTray;
    if (this._pendingAttachments.length === 0) {
      tray.classList.remove("has-items");
      tray.innerHTML = "";
      return;
    }

    tray.classList.add("has-items");
    tray.innerHTML = this._pendingAttachments
      .map((item, idx) => {
        const safeName = escapeHtml(item.name);
        const safePreview = item.isImg ? safeImageUrl(item.previewUrl) : "";
        const visual = safePreview
          ? `<img class="tc-draft-thumb" src="${escapeHtml(safePreview)}" alt="${safeName}" />`
          : `<span class="tc-draft-ext">${escapeHtml(fileExtension(item.name))}</span>`;
        return `
          <div class="tc-draft-chip">
            ${visual}
            <div class="tc-draft-meta">
              <div class="tc-draft-name" title="${safeName}">${safeName}</div>
              <div class="tc-draft-size tabular-nums">${escapeHtml(formatBytes(item.size))}</div>
            </div>
            <button type="button" class="tc-draft-remove" data-remove-draft="${idx}" aria-label="Remove ${safeName}">
              ${icons.x(12)}
            </button>
          </div>
        `;
      })
      .join("");
  }

  _renderReplyBanner() {
    const banner = this._el.replyBanner;
    if (!this._replyTo) {
      banner.classList.remove("is-visible");
      return;
    }
    this._el.replyAuthor.textContent = this._replyTo.authorName;
    this._el.replySnippet.textContent = formatSnippet(this._replyTo.text, 72);
    banner.style.borderLeftColor = sanitizeColor(this._replyTo.authorColor, this._replyTo.authorName);
    banner.classList.add("is-visible");
  }

  _updateSendState() {
    const hasText = this._el.input.value.trim().length > 0;
    const hasFiles = this._pendingAttachments.length > 0;
    this._el.sendBtn.disabled = this._sending || (!hasText && !hasFiles);
  }

  _pingTyping() {
    const hasText = this._el.input.value.trim().length > 0;
    if (!hasText) {
      store.setTyping(this.room, false);
      this._lastTypingPing = 0;
      return;
    }
    const now = Date.now();
    if (now - this._lastTypingPing >= TYPING_THROTTLE_MS) {
      this._lastTypingPing = now;
      store.setTyping(this.room, true);
    }
  }

  _renderTyping() {
    const users = store.getTyping(this.room);
    if (!users || users.length === 0) {
      this._el.typingContent.classList.remove("is-visible");
      this._el.typingText.textContent = "";
      return;
    }
    const firstNames = users.map((u) => String(u.name || "Someone").split(" ")[0]);
    let label = "";
    if (firstNames.length === 1) {
      label = `${firstNames[0]} is typing…`;
    } else if (firstNames.length === 2) {
      label = `${firstNames[0]} and ${firstNames[1]} are typing…`;
    } else {
      label = `${firstNames.length} people are typing…`;
    }
    this._el.typingText.textContent = label;
    this._el.typingContent.classList.add("is-visible");
  }

  async _handleSend() {
    if (this._sending) return;
    const text = this._el.input.value.trim();
    const drafts = [...this._pendingAttachments];
    if (!text && drafts.length === 0) return;

    const targetRoom = this.room;
    const targetCollection = this._collection;
    const replySnapshot = this._replyTo ? { ...this._replyTo } : null;

    this._sending = true;
    this._updateSendState();
    store.setTyping(targetRoom, false);
    this._lastTypingPing = 0;

    const uploaded = [];
    const fs = getFs();

    try {
      for (const draft of drafts) {
        const buffer = await draft.file.arrayBuffer();
        const bytes = new Uint8Array(buffer);
        const dataBase64 = bytesToBase64(bytes);
        const contentType = sanitizeContentType(draft.type);
        const path = `chat/${Date.now()}-${safeFilename(draft.name)}`;

        if (fs) {
          await fs.put({ path, content_type: contentType, data_base64: dataBase64 });
        }

        setCachedAttachment(path, new Blob([bytes], { type: contentType }), contentType, bytes.length);

        uploaded.push({ path, name: draft.name, content_type: contentType, size_bytes: bytes.length });
      }
    } catch {
      this._showNotice("Attachment upload failed. Please try again.");
      this._sending = false;
      this._updateSendState();
      return;
    }

    const me = store.getMe();
    const msg = {
      id: makeMessageId(),
      room: targetRoom,
      authorId: me.id,
      authorName: me.name,
      authorRole: me.role,
      authorColor: sanitizeColor(me.color, me.id),
      text,
      createdAt: Date.now(),
      editedAt: null,
      replyTo: replySnapshot,
      reactions: {},
      attachments: uploaded,
    };

    for (const draft of drafts) {
      if (typeof draft.previewUrl === "string" && draft.previewUrl.startsWith("blob:")) {
        URL.revokeObjectURL(draft.previewUrl);
      }
    }

    this._sending = false;
    if (this.room === targetRoom) {
      this._el.input.value = "";
      this._autoResizeTextarea(this._el.input, 132);
      this._pendingAttachments = [];
      this._replyTo = null;
      this._renderDraftTray();
      this._renderReplyBanner();
      this._updateSendState();

      this._messages.push(msg);
      this._unseenCount = 0;
      this._renderNewPill();
      this._renderMessages({ scrollToBottom: true });
    } else {
      this._updateSendState();
    }

    await this._persistMessage(msg, targetCollection);
    store.broadcast("chat", { room: targetRoom, action: "upsert", message: msg });
  }

  _openSearch() {
    const query = this._viewMode.kind === "search" ? this._viewMode.query : "";
    this._setViewMode({
      kind: "search",
      query,
      matchTotal: 0,
      activeIndex: query ? 0 : -1,
    });
  }

  _stepSearch(delta) {
    if (this._viewMode.kind !== "search" || this._viewMode.matchTotal === 0) return;
    const total = this._viewMode.matchTotal;
    if (this._viewMode.activeIndex < 0) {
      this._viewMode.activeIndex = delta > 0 ? 0 : total - 1;
    } else {
      this._viewMode.activeIndex = (this._viewMode.activeIndex + delta + total) % total;
    }
    this._highlightActiveMatch();
  }

  _updateSearchCounter() {
    const isSearch = this._viewMode.kind === "search";
    const hasQuery = isSearch && this._viewMode.query.length > 0;
    if (!hasQuery) {
      this._el.searchCount.textContent = "";
      this._el.searchPrev.disabled = true;
      this._el.searchNext.disabled = true;
      return;
    }
    if (this._viewMode.matchTotal === 0) {
      this._el.searchCount.textContent = "0 / 0";
      this._el.searchPrev.disabled = true;
      this._el.searchNext.disabled = true;
      return;
    }
    const current = Math.min(Math.max(this._viewMode.activeIndex, 0), this._viewMode.matchTotal - 1);
    this._viewMode.activeIndex = current;
    this._el.searchCount.textContent = `${current + 1} / ${this._viewMode.matchTotal}`;
    this._el.searchPrev.disabled = false;
    this._el.searchNext.disabled = false;
  }

  _highlightActiveMatch() {
    const marks = this._el.stream.querySelectorAll(".tc-mark");
    marks.forEach((m) => m.classList.remove("is-active"));
    if (this._viewMode.kind !== "search" || marks.length === 0 || this._viewMode.activeIndex < 0) {
      this._updateSearchCounter();
      return;
    }
    const idx = Math.min(this._viewMode.activeIndex, marks.length - 1);
    this._viewMode.activeIndex = idx;
    const active = marks[idx];
    if (active) {
      active.classList.add("is-active");
      active.scrollIntoView({ behavior: "smooth", block: "center" });
    }
    this._updateSearchCounter();
  }

  async _openLightbox(att) {
    const targetRoom = this.room;
    const entry = await fetchAttachmentData(att);
    if (!this.isConnected || this.room !== targetRoom) return;
    const safeSrc = entry ? safeImageUrl(entry.dataUrl) : "";
    if (!safeSrc) {
      this._showNotice("Could not load image preview.");
      return;
    }
    this._setOverlay({
      kind: "lightbox",
      data: {
        dataUrl: safeSrc,
        name: att.name,
        size: att.size_bytes || entry.sizeBytes,
      },
    });
  }

  async _downloadAttachment(att) {
    const entry = await fetchAttachmentData(att);
    if (!entry) {
      this._showNotice("Could not download attachment.");
      return;
    }
    triggerDownload(entry.dataUrl, att.name);
  }

  _isNearBottom() {
    const vp = this._el.viewport;
    return vp.scrollHeight - vp.scrollTop - vp.clientHeight <= NEAR_BOTTOM_PX;
  }

  _scrollToBottom(smooth) {
    const vp = this._el.viewport;
    if (smooth) {
      vp.scrollTo({ top: vp.scrollHeight, behavior: "smooth" });
    } else {
      vp.scrollTop = vp.scrollHeight;
    }
  }

  _renderNewPill() {
    const pill = this._el.newPill;
    if (this._unseenCount <= 0) {
      pill.classList.remove("is-visible");
      return;
    }
    const label = this._unseenCount === 1 ? "1 new message" : `${this._unseenCount} new messages`;
    pill.innerHTML = `<span>${label}</span>${icons.arrowDown(13)}`;
    pill.classList.add("is-visible");
  }

  _showNotice(message, { tone = "danger" } = {}) {
    if (this._noticeTimer) clearTimeout(this._noticeTimer);
    this._el.noticeText.textContent = message;
    this._el.notice.classList.toggle("is-info", tone === "info");
    this._el.notice.classList.add("is-visible");
    this._noticeTimer = setTimeout(() => this._clearNotice(), 4500);
  }

  _clearNotice() {
    if (this._noticeTimer) {
      clearTimeout(this._noticeTimer);
      this._noticeTimer = null;
    }
    this._el.notice?.classList.remove("is-visible");
  }

  _autoResizeTextarea(textarea, maxHeight) {
    textarea.style.height = "auto";
    textarea.style.height = `${Math.min(textarea.scrollHeight, maxHeight)}px`;
  }

  _hasFiles(event) {
    const types = event?.dataTransfer?.types;
    if (!types) return false;
    return Array.from(types).includes("Files");
  }
}

if (typeof customElements !== "undefined" && !customElements.get("twenty-chat")) {
  customElements.define("twenty-chat", TwentyChat);
}

export default TwentyChat;
