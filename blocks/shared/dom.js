/**
 * twenty.sh Studio Kit: Pure Browser & DOM Utilities
 * Stateless helpers with zero dependencies and zero multiplayer or network side effects.
 */

export const AVATAR_PALETTE = Object.freeze([
  "#b85a3a", // terracotta
  "#4d7c5d", // sage
  "#2b4cc4", // cobalt
  "#b57a24", // ochre
  "#7c4678", // plum
  "#4f6375", // slate
]);

const HEX_COLOR_RE = /^#[0-9a-f]{3,8}$/i;

export const SHARED_BASE_CSS = `
  *,
  *::before,
  *::after {
    box-sizing: border-box;
  }

  [hidden] {
    display: none !important;
  }

  :focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
    box-shadow: 0 0 0 4px var(--ring);
  }

  @media (prefers-reduced-motion: reduce) {
    *,
    *::before,
    *::after {
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
    }
  }
`;

export const THEME_KEY = "twenty:theme";

export function avatarColor(seed) {
  const str = String(seed || "");
  let hash = 2166136261;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return AVATAR_PALETTE[(hash >>> 0) % AVATAR_PALETTE.length];
}

export function sanitizeColor(color, fallbackSeed = "") {
  if (typeof color === "string") {
    const trimmed = color.trim();
    if (HEX_COLOR_RE.test(trimmed)) return trimmed;
  }
  return avatarColor(fallbackSeed);
}

export function initials(name) {
  const parts = String(name || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

export function readStorage(key, fallback = null) {
  try {
    const val = window.localStorage.getItem(key);
    return val === null ? fallback : val;
  } catch {
    return fallback;
  }
}

export function writeStorage(key, value) {
  try {
    window.localStorage.setItem(key, String(value));
  } catch {
    // Expected: storage may be unavailable in restricted browser contexts.
  }
}

export function slugify(str) {
  return String(str || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function makeId(prefix = "id") {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
  }
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

export function clampFixedPosition(
  anchorRect,
  boxW,
  boxH,
  { gap = 6, margin = 8, preferAbove = false } = {},
) {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1024;
  const vh = typeof window !== "undefined" ? window.innerHeight : 768;
  const aboveTop = anchorRect.top - boxH - gap;
  const belowTop = anchorRect.bottom + gap;
  const fitsAbove = aboveTop >= margin;
  const fitsBelow = belowTop + boxH <= vh - margin;

  let top = belowTop;
  let placement = "below";
  if (preferAbove) {
    if (fitsAbove || !fitsBelow) {
      top = aboveTop;
      placement = "above";
    }
  } else if (!fitsBelow && fitsAbove) {
    top = aboveTop;
    placement = "above";
  }

  const maxTop = Math.max(margin, vh - boxH - margin);
  const maxLeft = Math.max(margin, vw - boxW - margin);
  top = Math.min(Math.max(margin, top), maxTop);
  const left = Math.min(Math.max(margin, anchorRect.left), maxLeft);
  return { top, left, placement };
}

export function rovingKeyIndex(key, currentIndex, length) {
  if (length <= 0) return -1;
  const idx = Math.max(0, Math.min(currentIndex, length - 1));
  if (key === "ArrowRight" || key === "ArrowDown") return (idx + 1) % length;
  if (key === "ArrowLeft" || key === "ArrowUp") return (idx - 1 + length) % length;
  if (key === "Home") return 0;
  if (key === "End") return length - 1;
  return -1;
}

export function bytesToBase64(uint8Array) {
  const bytes = uint8Array instanceof Uint8Array ? uint8Array : new Uint8Array(uint8Array);
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    parts.push(String.fromCharCode.apply(null, slice));
  }
  return btoa(parts.join(""));
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = n;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(value)} B`;
  return `${value.toFixed(1)} ${units[idx]}`;
}

export function formatRelativeTime(ts) {
  const time = Number(ts);
  if (!Number.isFinite(time)) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - time) / 1000));
  if (diffSec < 45) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay === 1) return "Yesterday";
  return `${diffDay}d ago`;
}

export function formatTime(ts, mode) {
  if (mode === "relative" || (mode && mode.relative === true)) {
    return formatRelativeTime(ts);
  }
  const date = new Date(Number(ts));
  if (Number.isNaN(date.getTime())) return "";
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function safeFilename(name) {
  const raw =
    String(name || "")
      .split(/[\\/]/)
      .pop() || "";
  const lower = raw.toLowerCase();
  const dotIdx = lower.lastIndexOf(".");
  let stem = dotIdx > 0 ? lower.slice(0, dotIdx) : lower;
  let ext = dotIdx > 0 ? lower.slice(dotIdx + 1) : "";

  stem = stem
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/-{2,}/g, "-")
    .replace(/^[_.-]+|[_.-]+$/g, "");

  ext = ext.replace(/[^a-z0-9]+/g, "").slice(0, 12);

  if (!stem) stem = "file";
  const maxStem = ext ? Math.max(8, 63 - ext.length) : 64;
  stem = stem.slice(0, maxStem).replace(/[_.-]+$/g, "") || "file";

  return ext ? `${stem}.${ext}` : stem;
}
