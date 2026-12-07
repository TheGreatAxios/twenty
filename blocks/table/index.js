/**
 * twenty.sh Studio Kit: <twenty-table name="roadmap">
 * Keyboard-first data grid backed by twenty.db with cross-tab sync, column
 * drag-reorder, resize, inline cell editors, presence rings, and bulk actions.
 */

import { icons } from "../icons/index.js";
import { store } from "../multiplayer/sync.js";
import {
  SHARED_BASE_CSS,
  clampFixedPosition,
  escapeHtml,
  initials,
  makeId,
  readStorage,
  sanitizeColor,
  slugify,
  writeStorage,
} from "../shared/dom.js";

const COLUMN_TYPES = Object.freeze([
  { id: "text", label: "Text" },
  { id: "status", label: "Status" },
  { id: "person", label: "Person" },
  { id: "date", label: "Date" },
]);

const DEFAULT_COLUMNS = Object.freeze([
  { id: "feature", label: "Feature", type: "text", width: 195, hidden: false },
  { id: "status", label: "Status", type: "status", width: 126, hidden: false },
  { id: "owner", label: "Owner", type: "person", width: 156, hidden: false },
  { id: "updated", label: "Updated", type: "date", width: 120, hidden: false },
  { id: "notes", label: "Notes", type: "text", width: 310, hidden: false },
]);

const DEFAULT_COL_WIDTH_BY_TYPE = Object.freeze({ status: 134, date: 116, person: 168, text: 180 });
const DEFAULT_TABLE_NAME = "roadmap";
const DRAG_THRESHOLD_PX = 5;
const GESTURE_CLICK_SUPPRESS_MS = 120;
const MAX_COL_WIDTH = 480;
const MIN_COL_WIDTH = 96;
const MONTHS = Object.freeze(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]);

const ROADMAP_SEED_ROWS = Object.freeze([
  { id: "row-1", order: 0, cells: { feature: "Presence Halos", status: "Live", owner: "Grace Hopper", updated: "Dec 5", notes: "Organic color rings with 120ms hover intent" } },
  { id: "row-2", order: 1, cells: { feature: "Live Chat Attachments", status: "Live", owner: "Ada Lovelace", updated: "Dec 5", notes: "Drag-and-drop and clipboard paste with lightbox" } },
  { id: "row-3", order: 2, cells: { feature: "Column Drag & Resize", status: "In Review", owner: "Alan Turing", updated: "Dec 5", notes: "Pointer-tracked drop indicator and persisted widths" } },
  { id: "row-4", order: 3, cells: { feature: "Spotlight Switcher", status: "Live", owner: "Ada Lovelace", updated: "Dec 4", notes: "Cmd+K launcher with grouped app and action rows" } },
  { id: "row-5", order: 4, cells: { feature: "Desert Paper Tokens", status: "Live", owner: "Grace Hopper", updated: "Dec 4", notes: "Archival paper grain calibrated for three palettes" } },
  { id: "row-6", order: 5, cells: { feature: "Inline Cell Navigation", status: "Draft", owner: "Alan Turing", updated: "Dec 5", notes: "Enter down, Tab right, Esc revert across typed cells" } },
]);

const STATUS_OPTIONS = Object.freeze(["Live", "In Review", "Draft", "Paused"]);
const STATUS_RANK = Object.freeze({ Live: 0, "In Review": 1, Draft: 2, Paused: 3 });

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

function sanitizeName(name) {
  return slugify(String(name || DEFAULT_TABLE_NAME).replace(/\./g, "-")).slice(0, 44) || DEFAULT_TABLE_NAME;
}

function defaultTitleFor(name) {
  if (name === "roadmap") return "Studio Roadmap";
  return name.split(/[-_.]+/).filter(Boolean).map((p) => p[0].toUpperCase() + p.slice(1)).join(" ");
}

function todayShortDate() {
  const now = new Date();
  return `${MONTHS[now.getMonth()]} ${now.getDate()}`;
}

function statusTone(value) {
  if (value === "Live") return "ok";
  if (value === "In Review") return "warn";
  if (value === "Draft") return "info";
  return "muted";
}

function cloneMeta(meta) {
  return {
    title: String(meta?.title || "Studio Roadmap"),
    columns: Array.isArray(meta?.columns)
      ? meta.columns.map((c) => ({
          id: String(c.id),
          label: String(c.label || "Column"),
          type: COLUMN_TYPES.some((t) => t.id === c.type) ? c.type : "text",
          width: clamp(Number(c.width) || 160, MIN_COL_WIDTH, MAX_COL_WIDTH),
          hidden: Boolean(c.hidden),
        }))
      : DEFAULT_COLUMNS.map((c) => ({ ...c })),
  };
}

function cloneRow(row) {
  return {
    id: String(row.id),
    order: Number.isFinite(Number(row.order)) ? Number(row.order) : 0,
    cells: row.cells && typeof row.cells === "object" ? { ...row.cells } : {},
  };
}

function isEditableTarget(el) {
  if (!el || !(el instanceof Element)) return false;
  const tag = el.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return el.isContentEditable || Boolean(el.closest("[contenteditable='true']"));
}

function isOverlayOpen() {
  return Boolean(
    document.querySelector("twenty-switcher")?.shadowRoot?.querySelector('.overlay[data-open="true"]') ||
      document.querySelector("twenty-dock")?.isOpen,
  );
}

function readLocalJson(key) {
  const raw = readStorage(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function writeLocalJson(key, value) {
  writeStorage(key, JSON.stringify(value));
}

function renderFocusRingsHtml(editors) {
  if (!editors || editors.length === 0) return "";
  const badges = editors
    .slice(0, 2)
    .map((u) => {
      const color = sanitizeColor(u.color, u.id || u.name);
      return `<span class="row-focus-ring" style="background: ${escapeHtml(color)}; --focus-color: ${escapeHtml(color)}" title="${escapeHtml(u.name)} is editing">${escapeHtml(initials(u.name))}</span>`;
    })
    .join("");
  return `<div class="row-focus-stack">${badges}</div>`;
}

const STYLES = `
${SHARED_BASE_CSS}
:host { display: block; font-family: var(--sans); color: var(--ink); --table-row-h: 44px; }
button, input { font-family: inherit; color: inherit; }
.tabular-nums { font-variant-numeric: tabular-nums; }

.shell {
  position: relative; display: flex; flex-direction: column;
  background: var(--surface); border: var(--border-w, 1px) solid var(--line);
  border-radius: var(--r-lg); box-shadow: var(--shadow-sm), var(--bevel);
  overflow: hidden; transition: background-color var(--med) var(--ease), border-color var(--med) var(--ease);
}

/* Toolbar */
.toolbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 10px 14px; padding: 14px 16px 10px; border-bottom: var(--border-w, 1px) solid var(--line);
}
.title-group { display: flex; align-items: center; gap: 8px; min-width: 0; }
.table-title-btn, .table-title-input {
  padding: 3px 7px; margin: -3px -7px; border-radius: var(--r-sm);
  font-size: 15px; font-weight: 600; letter-spacing: -0.015em; color: var(--ink);
}
.table-title-btn {
  appearance: none; border: 1px solid transparent; background: transparent; cursor: text;
  max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  transition: background-color var(--fast) var(--ease), border-color var(--fast) var(--ease);
}
.table-title-btn:hover { background: var(--surface-2); }
.table-title-input { width: 220px; border: 1px solid var(--accent); background: var(--surface); outline: none; box-shadow: 0 0 0 3px var(--ring); }
.row-count { font-size: 12px; color: var(--muted); padding: 2px 8px; border-radius: var(--r-pill); background: var(--surface-2); font-variant-numeric: tabular-nums; }

.controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.search-wrap { position: relative; display: flex; align-items: center; }
.search-icon { position: absolute; left: 9px; display: inline-flex; color: var(--muted); pointer-events: none; }
.search-input {
  width: 196px; height: 30px; padding: 0 28px 0 29px;
  border: var(--border-w, 1px) solid var(--line); border-radius: var(--r-sm);
  background: var(--bg); font-size: 13px; color: var(--ink); outline: none;
  transition: border-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease), width var(--med) var(--ease), background-color var(--fast) var(--ease);
}
.search-input::placeholder { color: var(--muted); }
.search-input:focus { width: 236px; background: var(--surface); border-color: var(--accent); box-shadow: 0 0 0 3px var(--ring); }
.search-kbd {
  position: absolute; right: 7px; font-family: var(--mono); font-size: 10px; line-height: 1;
  padding: 3px 5px; border-radius: 4px; border: 1px solid var(--line-strong);
  color: var(--muted); background: var(--surface); pointer-events: none;
}
.search-input:focus ~ .search-kbd, .search-wrap.has-value .search-kbd { display: none; }
.search-clear {
  position: absolute; right: 5px; display: none; align-items: center; justify-content: center;
  width: 20px; height: 20px; border: none; border-radius: 4px; background: transparent; color: var(--muted); cursor: pointer;
}
.search-wrap.has-value .search-clear { display: inline-flex; }
.search-clear:hover { background: var(--surface-hover); color: var(--ink); }

.btn {
  display: inline-flex; align-items: center; gap: 5px; height: 30px; padding: 0 10px;
  border: var(--border-w, 1px) solid var(--line); border-radius: var(--r-sm);
  background: var(--surface); color: var(--ink-2); font-size: 12.5px; font-weight: 500;
  cursor: pointer; white-space: nowrap; box-shadow: var(--bevel);
  transition: background-color var(--fast) var(--ease), border-color var(--fast) var(--ease), color var(--fast) var(--ease), transform var(--fast) var(--ease);
}
.btn:hover, .btn.is-active { background: var(--surface-2); border-color: var(--line-strong); color: var(--ink); }
.btn:active { transform: translateY(0.5px); }
.btn-primary { background: var(--accent); border-color: transparent; color: var(--accent-ink); box-shadow: var(--shadow-sm); }
.btn-primary:hover { background: var(--accent); border-color: transparent; color: var(--accent-ink); filter: brightness(1.06); }
.btn-badge {
  display: inline-flex; align-items: center; justify-content: center; min-width: 16px; height: 16px;
  padding: 0 4px; border-radius: var(--r-pill); background: var(--accent-soft); color: var(--accent);
  font-size: 10.5px; font-weight: 600; font-variant-numeric: tabular-nums;
}

/* Filter bar */
.filter-bar {
  display: flex; align-items: center; gap: 6px; padding: 8px 16px;
  border-bottom: var(--border-w, 1px) solid var(--line);
  background: color-mix(in srgb, var(--surface-2) 38%, var(--surface)); overflow-x: auto;
}
.filter-pill {
  display: inline-flex; align-items: center; gap: 6px; height: 26px; padding: 0 10px;
  border: var(--border-w, 1px) solid transparent; border-radius: var(--r-pill);
  background: transparent; color: var(--muted); font-size: 12px; font-weight: 500;
  cursor: pointer; white-space: nowrap;
  transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease), border-color var(--fast) var(--ease), box-shadow var(--fast) var(--ease);
}
.filter-pill:hover { background: var(--surface-2); color: var(--ink); }
.filter-pill.is-active { background: var(--surface); color: var(--ink); border-color: var(--line-strong); box-shadow: var(--shadow-sm); }
.filter-count { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }
.filter-pill.is-active .filter-count { color: var(--ink-2); }

/* Table */
.table-scroll { position: relative; overflow-x: auto; overflow-y: visible; min-height: 180px; }
table { width: 100%; min-width: 100%; border-collapse: separate; border-spacing: 0; table-layout: fixed; }

thead th {
  position: relative; height: 36px; padding: 0; text-align: left;
  font-size: 11.5px; font-weight: 600; letter-spacing: 0.02em; color: var(--muted);
  background: color-mix(in srgb, var(--surface-2) 55%, var(--surface));
  border-bottom: var(--border-w, 1px) solid var(--line); border-right: var(--border-w, 1px) solid var(--line);
  user-select: none; vertical-align: middle; transition: background-color var(--fast) var(--ease), opacity var(--fast) var(--ease);
}
thead th:last-child, tbody td:last-child { border-right: none; }
thead th.col-header { cursor: grab; }
thead th.col-header:hover { background: var(--surface-2); color: var(--ink-2); }
thead th.is-drag-source, tbody td.is-drag-source { opacity: 0.36; }

.th-inner { display: flex; align-items: center; gap: 5px; height: 100%; padding: 0 12px 0 10px; min-width: 0; }
.th-grip { display: inline-flex; color: var(--muted); opacity: 0; margin-left: -4px; transition: opacity var(--fast) var(--ease); flex-shrink: 0; }
thead th.col-header:hover .th-grip { opacity: 0.65; }
.th-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 0 1 auto; }
.th-sort { display: inline-flex; color: var(--accent); flex-shrink: 0; }
.th-edit-btn {
  display: inline-flex; align-items: center; justify-content: center; width: 20px; height: 20px;
  margin-left: auto; border: none; border-radius: 4px; background: transparent; color: var(--muted);
  opacity: 0; cursor: pointer; flex-shrink: 0;
  transition: opacity var(--fast) var(--ease), background-color var(--fast) var(--ease), color var(--fast) var(--ease);
}
thead th.col-header:hover .th-edit-btn { opacity: 0.75; }
.th-edit-btn:hover { opacity: 1 !important; background: var(--surface-hover); color: var(--ink); }

.col-rename-input {
  width: 100%; height: 24px; padding: 0 6px; border: 1px solid var(--accent); border-radius: 4px;
  background: var(--surface); color: var(--ink); font-size: 12px; font-weight: 600; outline: none; box-shadow: 0 0 0 2px var(--ring);
}
.col-resize-handle { position: absolute; top: 0; right: -3px; width: 6px; height: 100%; cursor: col-resize; z-index: 4; }
.col-resize-handle::after {
  content: ""; position: absolute; top: 6px; bottom: 6px; left: 2px; width: 2px;
  border-radius: 2px; background: transparent; transition: background-color var(--fast) var(--ease);
}
.col-resize-handle:hover::after, .col-resize-handle.is-resizing::after { background: var(--accent); }

/* Selection & row presence */
.check-col { width: 40px; text-align: center; padding: 0 !important; border-right: var(--border-w, 1px) solid var(--line); }
.check-cell-wrap { position: relative; display: flex; align-items: center; justify-content: center; height: 100%; width: 100%; }
.row-focus-slot { position: absolute; left: 3px; top: 50%; transform: translateY(-50%); pointer-events: auto; }
.row-focus-stack { display: flex; flex-direction: column; gap: 2px; }
.row-focus-ring {
  width: 16px; height: 16px; border-radius: var(--r-pill, 999px);
  display: inline-flex; align-items: center; justify-content: center;
  font-size: 8px; font-weight: 700; color: #fff; cursor: default;
  box-shadow: 0 0 0 1.5px var(--surface), 0 0 0 3px var(--focus-color, var(--accent));
}

.checkbox-btn {
  display: inline-flex; align-items: center; justify-content: center; width: 16px; height: 16px; padding: 0;
  border: 1.5px solid var(--line-strong); border-radius: 4px; background: var(--surface); color: var(--accent-ink); cursor: pointer;
  transition: background-color var(--fast) var(--ease), border-color var(--fast) var(--ease), opacity var(--fast) var(--ease), transform var(--fast) var(--ease);
}
tbody .checkbox-btn { opacity: 0; }
tbody tr:hover .checkbox-btn, tbody tr.is-selected .checkbox-btn, .shell.has-selection tbody .checkbox-btn, tbody .checkbox-btn:focus-visible { opacity: 1; }
.checkbox-btn.is-checked, .checkbox-btn.is-indeterminate { background: var(--accent); border-color: var(--accent); }
.checkbox-indeterminate-bar { width: 8px; height: 1.75px; border-radius: 1px; background: currentColor; }

/* Rows & cells */
tbody tr { position: relative; height: var(--table-row-h); transition: background-color var(--fast) var(--ease); }
tbody tr:hover { background: color-mix(in srgb, var(--surface-2) 52%, var(--surface)); }
tbody tr.is-selected { background: color-mix(in srgb, var(--accent-soft) 72%, var(--surface)); }
tbody tr.is-selected:hover { background: color-mix(in srgb, var(--accent-soft) 95%, var(--surface)); }
tbody tr.has-remote-focus td:first-child { box-shadow: inset 3px 0 0 var(--row-remote-color, var(--accent)); }
tbody td {
  height: var(--table-row-h); padding: 0; border-bottom: var(--border-w, 1px) solid var(--line);
  border-right: var(--border-w, 1px) solid var(--line); vertical-align: middle;
  font-size: 13.5px; color: var(--ink); overflow: hidden; transition: opacity var(--fast) var(--ease);
}
tbody tr:last-child td { border-bottom: none; }

.cell { display: flex; align-items: center; width: 100%; height: 100%; padding: 0 12px; cursor: pointer; outline: none; min-width: 0; position: relative; }
.cell:focus-visible { box-shadow: inset 0 0 0 2px var(--accent); background: color-mix(in srgb, var(--accent-soft) 40%, transparent); outline: none; }
.cell-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; width: 100%; }
.cell-text.is-primary { font-weight: 500; color: var(--ink); }
.cell-text.is-secondary { color: var(--ink-2); }
.cell-text.is-empty { color: var(--muted); opacity: 0.5; }
.cell-date { font-size: 12.5px; color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%; }
.cell-input {
  width: 100%; height: 30px; padding: 0 8px; margin: 0 -4px; border: 1px solid var(--accent);
  border-radius: var(--r-sm); background: var(--surface); color: var(--ink); font-size: 13.5px; outline: none; box-shadow: 0 0 0 3px var(--ring);
}

/* Status & Person */
.status-pill {
  display: inline-flex; align-items: center; justify-content: center; height: 22px; padding: 0 8px;
  border-radius: var(--r-pill); border: var(--border-w, 1px) solid color-mix(in srgb, currentColor 24%, transparent);
  font-size: 11.5px; font-weight: 600; letter-spacing: 0.015em; line-height: 1; white-space: nowrap;
}
.status-ok { background: var(--ok-bg); color: var(--ok); }
.status-warn { background: var(--warn-bg); color: var(--warn); }
.status-info { background: var(--info-bg); color: var(--info); }
.status-muted { background: var(--surface-2); color: var(--muted); border-color: var(--line-strong); }

.person-chip { display: inline-flex; align-items: center; gap: 7px; min-width: 0; max-width: 100%; }
.mini-avatar {
  width: 20px; height: 20px; border-radius: var(--r-pill, 999px);
  display: inline-flex; align-items: center; justify-content: center;
  font-size: 9.5px; font-weight: 600; letter-spacing: 0.01em; color: #fff; flex-shrink: 0;
  box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.22);
}
.person-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 13px; color: var(--ink-2); }

/* Empty state */
.empty-state { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 10px; padding: 46px 20px; text-align: center; color: var(--muted); }
.empty-title { font-size: 13.5px; color: var(--ink-2); margin: 0; }

/* Popovers */
.popover {
  position: fixed; z-index: 1000; min-width: 184px; padding: 6px;
  border: var(--border-w, 1px) solid var(--line-strong); border-radius: var(--r-md);
  background: var(--surface); box-shadow: var(--shadow-lg), var(--bevel); outline: none;
  animation: popIn var(--fast) var(--ease);
}
@keyframes popIn { from { opacity: 0; transform: translateY(-4px) scale(0.98); } to { opacity: 1; transform: translateY(0) scale(1); } }
.pop-heading { font-size: 11px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--muted); padding: 5px 8px 6px; }
.pop-item, .col-toggle-row {
  display: flex; align-items: center; gap: 8px; width: 100%; padding: 6px 8px;
  border: none; border-radius: var(--r-sm); background: transparent; color: var(--ink);
  font-size: 13px; text-align: left; cursor: pointer; transition: background-color var(--fast) var(--ease);
}
.pop-item:hover, .pop-item.is-highlighted, .col-toggle-row:hover { background: var(--surface-2); }
.col-toggle-row[disabled] { opacity: 0.45; cursor: not-allowed; }
.pop-item-check { margin-left: auto; display: inline-flex; color: var(--accent); }
.pop-item-meta { font-size: 11.5px; color: var(--muted); margin-left: auto; }
.col-type-tag { margin-left: auto; font-size: 10.5px; color: var(--muted); text-transform: capitalize; }
.pop-field { padding: 4px 6px 6px; display: flex; flex-direction: column; gap: 6px; }
.pop-input { width: 100%; height: 30px; padding: 0 9px; border: 1px solid var(--line-strong); border-radius: var(--r-sm); background: var(--bg); color: var(--ink); font-size: 13px; outline: none; }
.pop-input:focus { border-color: var(--accent); background: var(--surface); box-shadow: 0 0 0 3px var(--ring); }
.seg-group { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3px; padding: 3px; border-radius: var(--r-sm); background: var(--surface-2); }
.seg-btn {
  height: 26px; border: none; border-radius: 4px; background: transparent; color: var(--muted);
  font-size: 11.5px; font-weight: 500; cursor: pointer;
  transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease), box-shadow var(--fast) var(--ease);
}
.seg-btn:hover { color: var(--ink); }
.seg-btn.is-active { background: var(--surface); color: var(--ink); box-shadow: var(--shadow-sm); }
.pop-actions { display: flex; justify-content: flex-end; gap: 6px; padding-top: 2px; }

/* Drag ghost & drop line */
.col-drag-ghost {
  position: fixed; z-index: 1100; pointer-events: none; display: inline-flex; align-items: center; gap: 6px;
  height: 34px; padding: 0 12px; border: 1px solid var(--accent); border-radius: var(--r-sm);
  background: color-mix(in srgb, var(--surface) 88%, transparent); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px);
  color: var(--ink); font-size: 12px; font-weight: 600; box-shadow: var(--shadow-md); transform: translate(-50%, -50%);
}
.col-drop-line { position: fixed; z-index: 1090; pointer-events: none; width: 2px; background: var(--accent); border-radius: 2px; }
.col-drop-line::before { content: ""; position: absolute; top: -3px; left: -3px; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }

/* Floating Bulk Action Bar */
.bulk-bar-anchor { position: sticky; bottom: 12px; left: 0; right: 0; display: flex; justify-content: center; pointer-events: none; height: 0; overflow: visible; z-index: 30; }
.bulk-bar {
  position: absolute; bottom: 12px; display: inline-flex; align-items: center; gap: 4px;
  padding: 5px 7px 5px 12px; border-radius: var(--r-pill); background: var(--ink); color: var(--surface);
  border: 1px solid color-mix(in srgb, var(--surface) 14%, transparent); box-shadow: var(--shadow-lg);
  pointer-events: none; opacity: 0; transform: translateY(14px) scale(0.97);
  transition: opacity var(--med) var(--ease), transform var(--med) var(--ease);
}
.bulk-bar.is-visible { pointer-events: auto; opacity: 1; transform: translateY(0) scale(1); }
.bulk-count { font-size: 12.5px; font-weight: 600; font-variant-numeric: tabular-nums; padding-right: 6px; }
.bulk-sep { width: 1px; height: 16px; background: color-mix(in srgb, var(--surface) 20%, transparent); margin: 0 3px; }
.bulk-btn {
  display: inline-flex; align-items: center; gap: 5px; height: 28px; padding: 0 10px;
  border: none; border-radius: var(--r-pill); background: transparent; color: var(--surface);
  font-size: 12px; font-weight: 500; cursor: pointer; transition: background-color var(--fast) var(--ease), color var(--fast) var(--ease);
}
.bulk-btn:hover { background: color-mix(in srgb, var(--surface) 14%, transparent); }
.bulk-btn-danger:hover { background: var(--danger); color: #fff; }
.bulk-esc { font-family: var(--mono); font-size: 10.5px; opacity: 0.72; }

@media (max-width: 480px) {
  .filter-bar { padding: 8px 10px; gap: 3px; }
  .filter-pill { padding: 4px 7px; font-size: 11.5px; gap: 4px; }
  .filter-count { font-size: 10.5px; }
}
`;

export class TwentyTable extends HTMLElement {
  static get observedAttributes() {
    return ["name"];
  }

  constructor() {
    super();
    this.attachShadow({ mode: "open" });

    this._safeName = DEFAULT_TABLE_NAME;
    this._meta = cloneMeta({ title: defaultTitleFor(DEFAULT_TABLE_NAME), columns: DEFAULT_COLUMNS });
    this._rows = [];
    this._searchQuery = "";
    this._statusFilter = "All";
    this._sort = { colId: null, dir: null };
    this._selectedIds = new Set();
    this._mode = { kind: "idle" };
    this._lastGestureEndAt = 0;
    this._unsubs = [];
    this._mounted = false;
    this._loadSeq = 0;

    this._onGlobalKeyDown = this._onGlobalKeyDown.bind(this);
    this._onGlobalPointerDown = this._onGlobalPointerDown.bind(this);
  }

  get name() {
    return this._safeName;
  }

  set name(val) {
    this.setAttribute("name", String(val || DEFAULT_TABLE_NAME));
  }

  connectedCallback() {
    this._safeName = sanitizeName(this.getAttribute("name"));
    if (!this._mounted) {
      this._buildShell();
      this._mounted = true;
    }

    window.addEventListener("keydown", this._onGlobalKeyDown);
    window.addEventListener("pointerdown", this._onGlobalPointerDown, true);

    this._unsubs = [
      store.subscribe("table", (payload) => this._handleRemoteTableEvent(payload)),
      store.subscribe("row-focus", (payload) => {
        if (!payload?.tableName || payload.tableName === this._safeName) this._patchRowFocus();
      }),
      store.subscribe("presence", () => this._handlePresenceUpdate()),
      store.subscribe("me", () => this._handlePresenceUpdate()),
    ];

    this._loadFromStorage();
  }

  disconnectedCallback() {
    window.removeEventListener("keydown", this._onGlobalKeyDown);
    window.removeEventListener("pointerdown", this._onGlobalPointerDown, true);
    for (const unsub of this._unsubs) unsub();
    this._unsubs = [];
    this._setMode({ kind: "idle" });
    store.setRowFocus(this._safeName, null);
  }

  attributeChangedCallback(attr, oldVal, newVal) {
    if (attr !== "name" || oldVal === newVal) return;
    const nextName = sanitizeName(newVal);
    if (nextName === this._safeName) return;
    this._setMode({ kind: "idle" });
    store.setRowFocus(this._safeName, null);
    this._safeName = nextName;
    this._selectedIds.clear();
    if (this._mounted) this._loadFromStorage();
  }

  _isRowScopedMode(mode) {
    if (mode.kind === "editing-cell") return true;
    return mode.kind === "popover" && (mode.popoverKind === "status" || mode.popoverKind === "person");
  }

  _setMode(next = { kind: "idle" }) {
    const prev = this._mode;
    if (prev === next) return;
    this._mode = next;

    if (typeof prev.cleanup === "function") prev.cleanup();

    if (prev.kind === "popover") {
      if (this._els?.popoverLayer) this._els.popoverLayer.innerHTML = "";
      this._els?.btnColumns?.classList.remove("is-active");
      this._els?.btnAddCol?.classList.remove("is-active");
    }

    if (this._isRowScopedMode(prev) && !this._isRowScopedMode(next)) {
      store.setRowFocus(this._safeName, null);
    }
  }

  _handlePresenceUpdate() {
    this._patchRowFocus();
  }

  addRow() {
    this._handleAddRow();
  }

  focusSearch() {
    if (this._els?.searchInput) {
      this._els.searchInput.focus();
      this._els.searchInput.select();
    }
  }

  _buildShell() {
    const root = this.shadowRoot;
    root.innerHTML = `
      <style>${STYLES}</style>
      <div class="shell" part="shell">
        <div class="toolbar">
          <div class="title-group">
            <div class="title-slot"></div>
            <span class="row-count tabular-nums"></span>
          </div>
          <div class="controls">
            <div class="search-wrap">
              <span class="search-icon">${icons.search(14)}</span>
              <input id="table-search-input" name="table-search" class="search-input" type="text" placeholder="Search rows..." aria-label="Search table rows" />
              <span class="search-kbd" aria-hidden="true">/</span>
              <button class="search-clear" type="button" aria-label="Clear search">${icons.x(12)}</button>
            </div>
            <button class="btn btn-columns" type="button" aria-haspopup="menu">
              ${icons.columns(14)}<span>Columns</span><span class="btn-badge" hidden></span>
            </button>
            <button class="btn btn-add-col" type="button" aria-haspopup="dialog">
              ${icons.plus(13)}<span>Column</span>
            </button>
            <button class="btn btn-primary btn-add-row" type="button">
              ${icons.plus(13)}<span>Row</span>
            </button>
          </div>
        </div>
        <div class="filter-bar" role="tablist" aria-label="Filter by status"></div>
        <div class="table-scroll">
          <table><colgroup></colgroup><thead></thead><tbody></tbody></table>
          <div class="empty-slot" hidden></div>
        </div>
        <div class="bulk-bar-anchor">
          <div class="bulk-bar" role="region" aria-label="Bulk row actions">
            <span class="bulk-count tabular-nums">0 selected</span>
            <span class="bulk-sep"></span>
            <button class="bulk-btn bulk-status-btn" type="button"><span>Set Status</span>${icons.chevronUp(12)}</button>
            <button class="bulk-btn bulk-dup-btn" type="button">${icons.copy(13)}<span>Duplicate</span></button>
            <button class="bulk-btn bulk-btn-danger bulk-del-btn" type="button">${icons.trash(13)}<span>Delete</span></button>
            <span class="bulk-sep"></span>
            <button class="bulk-btn bulk-clear-btn" type="button" title="Clear selection"><span class="bulk-esc">Esc</span></button>
          </div>
        </div>
        <div class="popover-layer"></div>
        <div class="drag-layer"></div>
      </div>
    `;

    const q = (sel) => root.querySelector(sel);
    this._els = {
      shell: q(".shell"), titleSlot: q(".title-slot"), rowCount: q(".row-count"),
      searchWrap: q(".search-wrap"), searchInput: q(".search-input"), searchClear: q(".search-clear"),
      btnColumns: q(".btn-columns"), btnColumnsBadge: q(".btn-columns .btn-badge"),
      btnAddCol: q(".btn-add-col"), btnAddRow: q(".btn-add-row"),
      filterBar: q(".filter-bar"), table: q("table"), colgroup: q("colgroup"),
      thead: q("thead"), tbody: q("tbody"), emptySlot: q(".empty-slot"),
      bulkBar: q(".bulk-bar"), bulkCount: q(".bulk-count"), bulkStatusBtn: q(".bulk-status-btn"),
      bulkDupBtn: q(".bulk-dup-btn"), bulkDelBtn: q(".bulk-del-btn"), bulkClearBtn: q(".bulk-clear-btn"),
      popoverLayer: q(".popover-layer"), dragLayer: q(".drag-layer"),
    };

    this._bindShellEvents();
    this._renderAll();
  }

  _bindShellEvents() {
    const { searchInput, searchClear, btnColumns, btnAddCol, btnAddRow, filterBar, thead, tbody, emptySlot, bulkStatusBtn, bulkDupBtn, bulkDelBtn, bulkClearBtn } = this._els;

    const applySearch = (val) => {
      this._searchQuery = val;
      this._els.searchWrap.classList.toggle("has-value", val.length > 0);
      this._renderFilters();
      this._renderBody();
      this._renderHeaderSelectAll();
    };

    searchInput.addEventListener("input", () => applySearch(searchInput.value));
    searchInput.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      e.preventDefault();
      e.stopPropagation();
      searchInput.value = "";
      searchInput.blur();
      applySearch("");
    });
    searchClear.addEventListener("click", () => {
      searchInput.value = "";
      searchInput.focus();
      applySearch("");
    });

    btnColumns.addEventListener("click", (e) => {
      e.stopPropagation();
      if (this._mode.kind === "popover" && this._mode.popoverKind === "columns") this._setMode({ kind: "idle" });
      else this._openColumnsPopover(btnColumns);
    });

    btnAddCol.addEventListener("click", (e) => {
      e.stopPropagation();
      if (this._mode.kind === "popover" && this._mode.popoverKind === "add-column") this._setMode({ kind: "idle" });
      else this._openAddColumnPopover(btnAddCol);
    });

    btnAddRow.addEventListener("click", () => this._handleAddRow());

    filterBar.addEventListener("click", (e) => {
      const pill = e.target.closest(".filter-pill[data-status]");
      if (!pill) return;
      this._statusFilter = pill.dataset.status;
      this._renderFilters();
      this._renderBody();
      this._renderHeaderSelectAll();
    });

    thead.addEventListener("pointerdown", (e) => {
      const resizeHandle = e.target.closest(".col-resize-handle[data-col-id]");
      if (resizeHandle) {
        this._startColumnResize(e, resizeHandle.dataset.colId, resizeHandle);
        return;
      }
      const th = e.target.closest("th.col-header[data-col-id]");
      if (!th || e.button !== 0 || e.target.closest(".col-rename-input") || e.target.closest(".th-edit-btn")) return;
      this._startColumnDrag(e, th.dataset.colId, th);
    });

    thead.addEventListener("click", (e) => {
      if (e.target.closest(".select-all-btn")) {
        this._toggleSelectAll();
        return;
      }
      const editBtn = e.target.closest(".th-edit-btn[data-col-id]");
      if (editBtn) {
        e.stopPropagation();
        this._startColumnRename(editBtn.dataset.colId);
        return;
      }
      if (e.target.closest(".col-rename-input") || e.target.closest(".col-resize-handle")) return;
      const th = e.target.closest("th.col-header[data-col-id]");
      if (!th || performance.now() - this._lastGestureEndAt < GESTURE_CLICK_SUPPRESS_MS || e.detail >= 2) return;
      this._cycleSort(th.dataset.colId);
    });

    thead.addEventListener("dblclick", (e) => {
      if (e.target.closest(".col-resize-handle") || e.target.closest(".col-rename-input")) return;
      const th = e.target.closest("th.col-header[data-col-id]");
      if (!th) return;
      e.preventDefault();
      this._startColumnRename(th.dataset.colId);
    });

    tbody.addEventListener("click", (e) => {
      const checkBtn = e.target.closest(".row-check-btn[data-row-id]");
      if (checkBtn) {
        e.stopPropagation();
        this._toggleRowSelection(checkBtn.dataset.rowId);
        return;
      }
      if (e.target.closest(".cell-input")) return;
      const cell = e.target.closest(".cell[data-row-id][data-col-id]");
      if (cell) this._activateCell(cell.dataset.rowId, cell.dataset.colId, cell);
    });

    tbody.addEventListener("keydown", (e) => {
      if (e.target.closest(".cell-input")) return;
      const cell = e.target.closest(".cell[data-row-id][data-col-id]");
      if (!cell) return;
      if (e.key === "Enter" || e.key === "F2" || (e.key === " " && cell.dataset.colType !== "text")) {
        e.preventDefault();
        this._activateCell(cell.dataset.rowId, cell.dataset.colId, cell);
      }
    });

    emptySlot.addEventListener("click", (e) => {
      if (e.target.closest(".empty-reset-btn")) this._resetFilters();
      else if (e.target.closest(".empty-add-btn")) this._handleAddRow();
    });

    bulkStatusBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      if (this._mode.kind === "popover" && this._mode.popoverKind === "bulk-status") this._setMode({ kind: "idle" });
      else this._openStatusPopover(bulkStatusBtn, null, null, true);
    });

    bulkDupBtn.addEventListener("click", () => this._duplicateSelectedRows());
    bulkDelBtn.addEventListener("click", () => this._deleteSelectedRows());
    bulkClearBtn.addEventListener("click", () => this._clearSelection());
  }

  _rowsCollection() {
    return `table-rows-${this._safeName}`;
  }

  _localMetaKey() {
    return `twenty:table:meta:${this._safeName}`;
  }

  _localRowsKey() {
    return `twenty:table:rows:${this._safeName}`;
  }

  _getDb() {
    const db = typeof window !== "undefined" ? window.twenty?.db : null;
    return db && typeof db.get === "function" && typeof db.put === "function" && typeof db.list === "function" ? db : null;
  }

  async _loadFromStorage() {
    const seq = ++this._loadSeq;
    const db = this._getDb();
    let loadedMeta = null;
    let loadedRows = null;

    if (db) {
      try {
        const [metaRes, rowsRes] = await Promise.all([
          db.get({ collection: "table-meta", key: this._safeName }).catch(() => null),
          db.list({ collection: this._rowsCollection() }).catch(() => null),
        ]);
        if (seq !== this._loadSeq) return;
        if (metaRes?.found && metaRes.value) loadedMeta = cloneMeta(metaRes.value);
        if (Array.isArray(rowsRes?.items)) {
          loadedRows = rowsRes.items
            .filter((item) => item && item.value)
            .map((item) => cloneRow({ id: item.key, ...item.value }));
        }
      } catch {
        // Expected: fallback to localStorage if db is unreachable.
      }
    }

    if (seq !== this._loadSeq) return;

    if (!loadedMeta) {
      const localMeta = readLocalJson(this._localMetaKey());
      loadedMeta = localMeta
        ? cloneMeta(localMeta)
        : cloneMeta({ title: defaultTitleFor(this._safeName), columns: DEFAULT_COLUMNS });
    }

    if (!loadedRows) {
      const localRows = readLocalJson(this._localRowsKey());
      loadedRows = Array.isArray(localRows) ? localRows.map(cloneRow) : [];
    }

    let didSeed = false;
    if (loadedRows.length === 0 && this._safeName === "roadmap") {
      loadedRows = ROADMAP_SEED_ROWS.map(cloneRow);
      didSeed = true;
    }

    loadedRows.sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
    this._meta = loadedMeta;
    this._rows = loadedRows;
    this._renderAll();

    if (didSeed) {
      this._persistMeta({ silentBroadcast: true });
      for (const row of this._rows) this._persistRow(row, { silentBroadcast: true, skipLocalSave: true });
      writeLocalJson(this._localRowsKey(), this._rows);
    }
  }

  _persistMeta({ silentBroadcast = false } = {}) {
    writeLocalJson(this._localMetaKey(), this._meta);
    const db = this._getDb();
    if (db) {
      db.put({ collection: "table-meta", key: this._safeName, value: this._meta }).catch(() => {
        // Expected: db grant may be read-only in preview mode.
      });
    }
    if (!silentBroadcast) {
      store.broadcast("table", { tableName: this._safeName, kind: "meta", meta: cloneMeta(this._meta) });
    }
  }

  _persistRow(row, { silentBroadcast = false, skipLocalSave = false } = {}) {
    if (!skipLocalSave) writeLocalJson(this._localRowsKey(), this._rows);
    const db = this._getDb();
    if (db) {
      db.put({ collection: this._rowsCollection(), key: row.id, value: row }).catch(() => {
        // Expected: db grant may be read-only in preview mode.
      });
    }
    if (!silentBroadcast) {
      store.broadcast("table", { tableName: this._safeName, kind: "row-upsert", row: cloneRow(row) });
    }
  }

  _deleteRowFromDb(rowId, { silentBroadcast = false, skipLocalSave = false } = {}) {
    if (!skipLocalSave) writeLocalJson(this._localRowsKey(), this._rows);
    const db = this._getDb();
    if (db && typeof db.delete === "function") {
      db.delete({ collection: this._rowsCollection(), key: rowId }).catch(() => {
        // Expected: db grant may be read-only in preview mode.
      });
    }
    if (!silentBroadcast) {
      store.broadcast("table", { tableName: this._safeName, kind: "row-delete", rowId });
    }
  }

  _handleRemoteTableEvent(payload) {
    if (!payload || payload.tableName !== this._safeName) return;

    if (payload.kind === "meta" && payload.meta) {
      this._meta = cloneMeta(payload.meta);
      writeLocalJson(this._localMetaKey(), this._meta);
      if (this._mode.kind !== "editing-title") this._renderTitle();
      this._renderColumnsBadge();
      if (this._mode.kind !== "renaming-col") this._renderHeader();
      if (this._mode.kind !== "editing-cell") this._renderBody();
      return;
    }

    if (payload.kind === "row-upsert" && payload.row) {
      const incoming = cloneRow(payload.row);
      const idx = this._rows.findIndex((r) => r.id === incoming.id);
      if (idx >= 0) this._rows[idx] = incoming;
      else this._rows.push(incoming);
      this._rows.sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));
      writeLocalJson(this._localRowsKey(), this._rows);
      this._renderFilters();
      this._renderRowCount();
      if (this._mode.kind !== "editing-cell") this._renderBody();
      this._renderBulkBar();
      return;
    }

    if (payload.kind === "row-delete" && payload.rowId) {
      this._rows = this._rows.filter((r) => r.id !== payload.rowId);
      this._selectedIds.delete(payload.rowId);
      writeLocalJson(this._localRowsKey(), this._rows);
      if (this._mode.kind === "editing-cell" && this._mode.rowId === payload.rowId) {
        this._setMode({ kind: "idle" });
      }
      this._renderFilters();
      this._renderRowCount();
      if (this._mode.kind !== "editing-cell") this._renderBody();
      this._renderHeaderSelectAll();
      this._renderBulkBar();
    }
  }

  _visibleColumns() {
    return this._meta.columns.filter((c) => !c.hidden);
  }

  _statusColumn() {
    return this._meta.columns.find((c) => c.type === "status") || null;
  }

  _searchMatchedRows() {
    const q = this._searchQuery.trim().toLowerCase();
    if (!q) return this._rows;
    return this._rows.filter((row) =>
      this._meta.columns.some((col) => {
        const val = row.cells?.[col.id];
        return val != null && String(val).toLowerCase().includes(q);
      }),
    );
  }

  _visibleRows() {
    let rows = this._searchMatchedRows();
    const statusCol = this._statusColumn();
    if (this._statusFilter !== "All" && statusCol) {
      rows = rows.filter((row) => String(row.cells?.[statusCol.id] || "") === this._statusFilter);
    }

    if (this._sort.colId && this._sort.dir) {
      const col = this._meta.columns.find((c) => c.id === this._sort.colId);
      if (col) {
        const mult = this._sort.dir === "asc" ? 1 : -1;
        rows = [...rows].sort((a, b) => {
          const av = String(a.cells?.[col.id] ?? "");
          const bv = String(b.cells?.[col.id] ?? "");
          if (col.type === "status") {
            const diff = (STATUS_RANK[av] ?? 99) - (STATUS_RANK[bv] ?? 99);
            if (diff !== 0) return diff * mult;
          }
          return av.localeCompare(bv, undefined, { numeric: true, sensitivity: "base" }) * mult;
        });
      }
    }

    return rows;
  }

  _personColor(name) {
    const trimmed = String(name || "").trim();
    if (!trimmed) return sanitizeColor("", "anon");
    const match = store.getPresence("studio").find((m) => m.name.toLowerCase() === trimmed.toLowerCase());
    return sanitizeColor(match?.color, match?.id || trimmed.toLowerCase());
  }

  _renderAll() {
    this._renderTitle();
    this._renderRowCount();
    this._renderColumnsBadge();
    this._renderFilters();
    this._renderHeader();
    this._renderBody();
    this._renderBulkBar();
  }

  _renderTitle() {
    const slot = this._els.titleSlot;
    if (this._mode.kind === "editing-title") {
      slot.innerHTML = `<input id="table-title-input" name="table-title" class="table-title-input" type="text" value="${escapeHtml(this._meta.title)}" aria-label="Rename table" />`;
      const input = slot.querySelector(".table-title-input");
      input.focus();
      input.select();

      let done = false;
      const finish = (save) => {
        if (done) return;
        done = true;
        const next = input.value.trim();
        if (this._mode.kind === "editing-title") this._setMode({ kind: "idle" });
        if (save && next && next !== this._meta.title) {
          this._meta.title = next.slice(0, 64);
          this._persistMeta();
        }
        this._renderTitle();
      };

      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); finish(true); }
        else if (e.key === "Escape") { e.preventDefault(); finish(false); }
      });
      input.addEventListener("blur", () => finish(true));
      return;
    }

    slot.innerHTML = `<button class="table-title-btn" type="button" title="Click to rename table">${escapeHtml(this._meta.title)}</button>`;
    slot.querySelector(".table-title-btn").addEventListener("click", () => {
      this._setMode({ kind: "editing-title" });
      this._renderTitle();
    });
  }

  _renderRowCount() {
    const total = this._rows.length;
    const shown = this._visibleRows().length;
    this._els.rowCount.textContent = shown !== total ? `${shown} of ${total}` : `${total} ${total === 1 ? "row" : "rows"}`;
  }

  _renderColumnsBadge() {
    const hiddenCount = this._meta.columns.filter((c) => c.hidden).length;
    this._els.btnColumnsBadge.textContent = hiddenCount > 0 ? `-${hiddenCount}` : "";
    this._els.btnColumnsBadge.hidden = hiddenCount === 0;
  }

  _renderFilters() {
    const matched = this._searchMatchedRows();
    const statusCol = this._statusColumn();
    const counts = { All: matched.length };
    for (const st of STATUS_OPTIONS) counts[st] = 0;

    if (statusCol) {
      for (const row of matched) {
        const val = String(row.cells?.[statusCol.id] || "");
        if (Object.prototype.hasOwnProperty.call(counts, val)) counts[val] += 1;
      }
    }

    this._els.filterBar.innerHTML = ["All", ...STATUS_OPTIONS]
      .map((status) => {
        const isActive = this._statusFilter === status;
        return `<button class="filter-pill${isActive ? " is-active" : ""}" type="button" role="tab" aria-selected="${isActive}" data-status="${escapeHtml(status)}"><span>${escapeHtml(status)}</span><span class="filter-count tabular-nums">${counts[status]}</span></button>`;
      })
      .join("");
  }

  _sortIconHtml(colId) {
    if (this._sort.colId !== colId) return "";
    if (this._sort.dir === "asc") return icons.chevronUp(12);
    if (this._sort.dir === "desc") return icons.chevronDown(12);
    return "";
  }

  _syncSortIcons() {
    this._els.thead.querySelectorAll("th.col-header[data-col-id]").forEach((th) => {
      const sortEl = th.querySelector(".th-sort");
      if (sortEl) sortEl.innerHTML = this._sortIconHtml(th.dataset.colId);
    });
  }

  _renderHeader() {
    const cols = this._visibleColumns();
    const renamingColId = this._mode.kind === "renaming-col" ? this._mode.colId : null;

    this._els.colgroup.innerHTML = [
      '<col style="width: 40px" />',
      ...cols.map((c) => `<col data-col-id="${escapeHtml(c.id)}" style="width: ${c.width}px" />`),
    ].join("");

    const cellsHtml = cols
      .map((col) => {
        if (renamingColId === col.id) {
          return `<th class="col-header" data-col-id="${escapeHtml(col.id)}"><div class="th-inner"><input id="col-rename-${escapeHtml(col.id)}" name="column-label" class="col-rename-input" type="text" value="${escapeHtml(col.label)}" data-col-id="${escapeHtml(col.id)}" aria-label="Rename column" /></div><div class="col-resize-handle" data-col-id="${escapeHtml(col.id)}"></div></th>`;
        }
        return `<th class="col-header" data-col-id="${escapeHtml(col.id)}" title="Click to sort · Double-click to rename · Drag to reorder"><div class="th-inner"><span class="th-grip">${icons.grip(12)}</span><span class="th-label">${escapeHtml(col.label)}</span><span class="th-sort">${this._sortIconHtml(col.id)}</span><button class="th-edit-btn" type="button" data-col-id="${escapeHtml(col.id)}" aria-label="Rename ${escapeHtml(col.label)}" title="Rename column">${icons.edit(12)}</button></div><div class="col-resize-handle" data-col-id="${escapeHtml(col.id)}"></div></th>`;
      })
      .join("");

    this._els.thead.innerHTML = `<tr><th class="check-col"><div class="check-cell-wrap"><button class="checkbox-btn select-all-btn" type="button" aria-label="Select all visible rows"></button></div></th>${cellsHtml}</tr>`;
    this._renderHeaderSelectAll();

    if (renamingColId) {
      const input = this._els.thead.querySelector(".col-rename-input");
      if (input) {
        input.focus();
        input.select();
        let finished = false;
        const finish = (save) => {
          if (finished) return;
          finished = true;
          const nextLabel = input.value.trim();
          const target = this._meta.columns.find((c) => c.id === renamingColId);
          if (this._mode.kind === "renaming-col") this._setMode({ kind: "idle" });
          if (save && target && nextLabel && nextLabel !== target.label) {
            target.label = nextLabel.slice(0, 40);
            this._persistMeta();
          }
          this._renderHeader();
        };
        input.addEventListener("keydown", (e) => {
          if (e.key === "Enter") { e.preventDefault(); finish(true); }
          else if (e.key === "Escape") { e.preventDefault(); finish(false); }
        });
        input.addEventListener("blur", () => finish(true));
      }
    }
  }

  _renderHeaderSelectAll() {
    const btn = this._els.thead.querySelector(".select-all-btn");
    if (!btn) return;
    const visible = this._visibleRows();
    const selectedVisible = visible.filter((r) => this._selectedIds.has(r.id)).length;
    const allChecked = visible.length > 0 && selectedVisible === visible.length;
    const indeterminate = selectedVisible > 0 && selectedVisible < visible.length;

    btn.classList.toggle("is-checked", allChecked);
    btn.classList.toggle("is-indeterminate", indeterminate);
    btn.setAttribute("aria-checked", indeterminate ? "mixed" : String(allChecked));
    if (allChecked) btn.innerHTML = icons.check(11);
    else if (indeterminate) btn.innerHTML = '<span class="checkbox-indeterminate-bar"></span>';
    else btn.innerHTML = "";
  }

  _patchRowFocus() {
    const remoteFocus = store.getRowFocus(this._safeName);
    this._els.tbody.querySelectorAll("tr[data-row-id]").forEach((tr) => {
      const editors = remoteFocus[tr.dataset.rowId] || [];
      const hasRemote = editors.length > 0;
      tr.classList.toggle("has-remote-focus", hasRemote);
      if (hasRemote) {
        tr.style.setProperty("--row-remote-color", sanitizeColor(editors[0].color, editors[0].id || editors[0].name));
      } else {
        tr.style.removeProperty("--row-remote-color");
      }
      const slot = tr.querySelector(".row-focus-slot");
      if (slot) slot.innerHTML = renderFocusRingsHtml(editors);
    });
  }

  _renderCellInner(row, col, colIdx) {
    const val = row.cells?.[col.id] ?? "";
    const isEditing =
      this._mode.kind === "editing-cell" && this._mode.rowId === row.id && this._mode.colId === col.id;

    if (isEditing && (col.type === "text" || col.type === "date")) {
      return `<input id="cell-edit-${escapeHtml(row.id)}-${escapeHtml(col.id)}" name="cell-value" class="cell-input" type="text" value="${escapeHtml(val)}" data-row-id="${escapeHtml(row.id)}" data-col-id="${escapeHtml(col.id)}" aria-label="${escapeHtml(col.label)}" />`;
    }
    if (col.type === "status") {
      const label = String(val || "Draft");
      return `<span class="status-pill status-${statusTone(label)}">${escapeHtml(label)}</span>`;
    }
    if (col.type === "person") {
      const person = String(val || "").trim();
      if (!person) return '<span class="cell-text is-empty">Unassigned</span>';
      const color = this._personColor(person);
      return `<span class="person-chip"><span class="mini-avatar" style="background: ${escapeHtml(color)}">${escapeHtml(initials(person))}</span><span class="person-name">${escapeHtml(person)}</span></span>`;
    }
    if (col.type === "date") {
      const text = String(val || "").trim();
      return text ? `<span class="cell-date tabular-nums">${escapeHtml(text)}</span>` : '<span class="cell-text is-empty">—</span>';
    }
    const text = String(val || "");
    const cls = !text ? "cell-text is-empty" : colIdx === 0 ? "cell-text is-primary" : "cell-text is-secondary";
    return `<span class="${cls}">${text ? escapeHtml(text) : "Empty"}</span>`;
  }

  _renderBody() {
    const cols = this._visibleColumns();
    const visibleRows = this._visibleRows();
    const remoteFocus = store.getRowFocus(this._safeName);

    this._renderRowCount();
    this._els.shell.classList.toggle("has-selection", this._selectedIds.size > 0);

    if (visibleRows.length === 0) {
      this._els.tbody.innerHTML = "";
      this._els.emptySlot.hidden = false;
      const hasFilters = this._searchQuery.trim().length > 0 || this._statusFilter !== "All";
      if (hasFilters) {
        const msg = this._searchQuery.trim()
          ? `No rows match "${escapeHtml(this._searchQuery.trim())}"`
          : `No "${escapeHtml(this._statusFilter)}" rows`;
        this._els.emptySlot.innerHTML = `<div class="empty-state"><p class="empty-title">${msg}</p><button class="btn empty-reset-btn" type="button">Reset filters</button></div>`;
      } else {
        this._els.emptySlot.innerHTML = `<div class="empty-state"><p class="empty-title">No rows yet</p><button class="btn btn-primary empty-add-btn" type="button">${icons.plus(13)}<span>Add first row</span></button></div>`;
      }
      return;
    }

    this._els.emptySlot.hidden = true;
    this._els.emptySlot.innerHTML = "";

    this._els.tbody.innerHTML = visibleRows
      .map((row) => {
        const selected = this._selectedIds.has(row.id);
        const editors = remoteFocus[row.id] || [];
        const hasRemote = editors.length > 0;
        const remoteColor = hasRemote ? sanitizeColor(editors[0].color, editors[0].id || editors[0].name) : "";
        const rowStyle = hasRemote ? ` style="--row-remote-color: ${escapeHtml(remoteColor)}"` : "";
        const rowClasses = [selected ? "is-selected" : "", hasRemote ? "has-remote-focus" : ""].filter(Boolean).join(" ");

        const tds = cols
          .map(
            (col, colIdx) =>
              `<td data-col-id="${escapeHtml(col.id)}"><div class="cell" tabindex="0" data-row-id="${escapeHtml(row.id)}" data-col-id="${escapeHtml(col.id)}" data-col-type="${escapeHtml(col.type)}">${this._renderCellInner(row, col, colIdx)}</div></td>`,
          )
          .join("");

        return `<tr class="${rowClasses}" data-row-id="${escapeHtml(row.id)}"${rowStyle}><td class="check-col"><div class="check-cell-wrap"><div class="row-focus-slot">${renderFocusRingsHtml(editors)}</div><button class="checkbox-btn row-check-btn${selected ? " is-checked" : ""}" type="button" data-row-id="${escapeHtml(row.id)}" aria-label="Select row" aria-checked="${selected}">${selected ? icons.check(11) : ""}</button></div></td>${tds}</tr>`;
      })
      .join("");

    if (this._mode.kind === "editing-cell") this._wireActiveCellInput();
  }

  _renderBulkBar() {
    const count = this._selectedIds.size;
    this._els.bulkCount.textContent = `${count} selected`;
    this._els.bulkBar.classList.toggle("is-visible", count > 0);
  }

  _activateCell(rowId, colId, cellEl) {
    const col = this._meta.columns.find((c) => c.id === colId);
    if (!col) return;

    if (col.type === "status" || col.type === "person") {
      const liveAnchor = cellEl?.isConnected ? cellEl : this._findCellEl(rowId, colId);
      const anchorRect = liveAnchor?.getBoundingClientRect() || null;
      store.setRowFocus(this._safeName, rowId);
      const freshAnchor = this._findCellEl(rowId, colId) || liveAnchor;
      if (freshAnchor || anchorRect) {
        if (col.type === "status") this._openStatusPopover(freshAnchor, rowId, colId, false, anchorRect);
        else this._openPersonPopover(freshAnchor, rowId, colId, anchorRect);
      }
      return;
    }

    this._setMode({ kind: "editing-cell", rowId, colId });
    store.setRowFocus(this._safeName, rowId);
    this._renderBody();
  }

  _wireActiveCellInput() {
    const input = this._els.tbody.querySelector(".cell-input");
    if (!input || this._mode.kind !== "editing-cell") return;

    const { rowId, colId } = this._mode;
    const row = this._rows.find((r) => r.id === rowId);
    const originalVal = String(row?.cells?.[colId] ?? "");
    input.focus();
    input.select();

    let settled = false;
    const finish = (commitChange, nextAction) => {
      if (settled) return;
      settled = true;
      const nextVal = input.value;

      if (commitChange && row && nextVal !== originalVal) {
        row.cells[colId] = nextVal;
        this._persistRow(row);
        this._renderFilters();
      }

      if (nextAction === "down") {
        this._moveVertical(rowId, colId, 1);
      } else if (nextAction === "right" || nextAction === "left") {
        this._moveHorizontal(rowId, colId, nextAction === "right" ? 1 : -1);
      } else {
        if (this._mode.kind === "editing-cell" && this._mode.rowId === rowId && this._mode.colId === colId) {
          this._setMode({ kind: "idle" });
        }
        this._renderBody();
        if (nextAction === "focus-cell") this._findCellEl(rowId, colId)?.focus();
      }
    };

    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); e.stopPropagation(); finish(true, "down"); }
      else if (e.key === "Tab") { e.preventDefault(); e.stopPropagation(); finish(true, e.shiftKey ? "left" : "right"); }
      else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); finish(false, "focus-cell"); }
    });
    input.addEventListener("blur", () => finish(true, null));
  }

  _moveVertical(rowId, colId, delta) {
    const visible = this._visibleRows();
    const nextRow = visible[visible.findIndex((r) => r.id === rowId) + delta];
    if (nextRow) {
      this._activateCell(nextRow.id, colId, null);
    } else {
      this._setMode({ kind: "idle" });
      this._renderBody();
      this._findCellEl(rowId, colId)?.focus();
    }
  }

  _moveHorizontal(rowId, colId, delta) {
    const visibleCols = this._visibleColumns();
    const visibleRows = this._visibleRows();
    const colIdx = visibleCols.findIndex((c) => c.id === colId);
    const rowIdx = visibleRows.findIndex((r) => r.id === rowId);
    if (colIdx < 0 || rowIdx < 0) {
      this._setMode({ kind: "idle" });
      this._renderBody();
      return;
    }

    let nextColIdx = colIdx + delta;
    let nextRowIdx = rowIdx;
    if (nextColIdx >= visibleCols.length) { nextColIdx = 0; nextRowIdx += 1; }
    else if (nextColIdx < 0) { nextColIdx = visibleCols.length - 1; nextRowIdx -= 1; }

    const nextRow = visibleRows[nextRowIdx];
    const nextCol = visibleCols[nextColIdx];
    if (nextRow && nextCol) {
      if (nextCol.type === "text" || nextCol.type === "date") {
        this._activateCell(nextRow.id, nextCol.id, null);
      } else {
        this._setMode({ kind: "idle" });
        this._renderBody();
        this._findCellEl(nextRow.id, nextCol.id)?.focus();
      }
    } else {
      this._setMode({ kind: "idle" });
      this._renderBody();
      this._findCellEl(rowId, colId)?.focus();
    }
  }

  _findCellEl(rowId, colId) {
    for (const el of this._els.tbody.querySelectorAll(".cell")) {
      if (el.dataset.rowId === rowId && el.dataset.colId === colId) return el;
    }
    return null;
  }

  _positionPopover(popEl, anchorOrRect, { preferAbove = false, alignRight = false, fallbackRect = null } = {}) {
    let rect = null;
    if (anchorOrRect && typeof anchorOrRect.getBoundingClientRect === "function" && anchorOrRect.isConnected) {
      const measured = anchorOrRect.getBoundingClientRect();
      if (measured.width > 0 || measured.height > 0) rect = measured;
    } else if (anchorOrRect && typeof anchorOrRect.top === "number" && typeof anchorOrRect.left === "number") {
      rect = anchorOrRect;
    }
    if (!rect && fallbackRect && typeof fallbackRect.top === "number") rect = fallbackRect;
    if (!rect) return;

    const popRect = popEl.getBoundingClientRect();
    const anchor = { top: rect.top, bottom: rect.bottom, left: alignRight ? rect.right - popRect.width : rect.left };
    const pos = clampFixedPosition(anchor, popRect.width, popRect.height, { gap: 6, margin: 8, preferAbove });
    popEl.style.left = `${Math.round(pos.left)}px`;
    popEl.style.top = `${Math.round(pos.top)}px`;
  }

  _openMenuPopover({ popoverKind, anchorEl, anchorRect = null, width = null, role = null, preferAbove = false, alignRight = false, activeBtn = null, focusOnClose = null, build }) {
    const pop = document.createElement("div");
    pop.className = "popover";
    if (width) pop.style.width = width;
    if (role) { pop.setAttribute("role", role); pop.tabIndex = -1; }

    let customCleanup = null;
    const close = ({ restoreFocus = false } = {}) => {
      this._setMode({ kind: "idle" });
      if (restoreFocus) {
        const target = typeof focusOnClose === "function" ? focusOnClose() : focusOnClose;
        target?.focus();
      }
    };

    this._setMode({ kind: "popover", popoverKind, el: pop, anchorEl, cleanup: () => customCleanup?.() });
    if (activeBtn) activeBtn.classList.add("is-active");
    customCleanup = build(pop, close) || null;
    this._els.popoverLayer.appendChild(pop);
    this._positionPopover(pop, anchorEl, { preferAbove, alignRight, fallbackRect: anchorRect });
    return pop;
  }

  _openStatusPopover(anchorEl, rowId, colId, isBulk, anchorRect = null) {
    const row = !isBulk ? this._rows.find((r) => r.id === rowId) : null;
    const current = row ? String(row.cells?.[colId] || "Draft") : "";
    let activeIdx = Math.max(0, STATUS_OPTIONS.indexOf(current));

    const pop = this._openMenuPopover({
      popoverKind: isBulk ? "bulk-status" : "status",
      anchorEl, anchorRect, role: "menu", preferAbove: isBulk,
      focusOnClose: isBulk ? null : () => this._findCellEl(rowId, colId),
      build: (el, close) => {
        const renderItems = () => {
          el.innerHTML = STATUS_OPTIONS.map((opt, idx) => {
            const hi = idx === activeIdx ? " is-highlighted" : "";
            const checked = !isBulk && opt === current ? `<span class="pop-item-check">${icons.check(13)}</span>` : "";
            return `<button class="pop-item${hi}" type="button" role="menuitem" data-status="${escapeHtml(opt)}" data-idx="${idx}"><span class="status-pill status-${statusTone(opt)}">${escapeHtml(opt)}</span>${checked}</button>`;
          }).join("");
        };

        const selectStatus = (status) => {
          if (isBulk) this._bulkSetStatus(status);
          else if (row) {
            if (row.cells[colId] !== status) { row.cells[colId] = status; this._persistRow(row); }
            this._renderFilters();
            this._renderBody();
          }
          close({ restoreFocus: !isBulk });
        };

        renderItems();
        el.addEventListener("mousemove", (e) => {
          const item = e.target.closest(".pop-item[data-idx]");
          if (!item) return;
          const idx = Number(item.dataset.idx);
          if (idx !== activeIdx) {
            activeIdx = idx;
            el.querySelectorAll(".pop-item").forEach((node, i) => node.classList.toggle("is-highlighted", i === activeIdx));
          }
        });
        el.addEventListener("click", (e) => {
          const item = e.target.closest(".pop-item[data-status]");
          if (item) selectStatus(item.dataset.status);
        });
        el.addEventListener("keydown", (e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); activeIdx = (activeIdx + 1) % STATUS_OPTIONS.length; renderItems(); }
          else if (e.key === "ArrowUp") { e.preventDefault(); activeIdx = (activeIdx - 1 + STATUS_OPTIONS.length) % STATUS_OPTIONS.length; renderItems(); }
          else if (e.key === "Enter") { e.preventDefault(); selectStatus(STATUS_OPTIONS[activeIdx]); }
          else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close({ restoreFocus: !isBulk }); }
        });
      },
    });
    pop.focus();
  }

  _openPersonPopover(anchorEl, rowId, colId, anchorRect = null) {
    const row = this._rows.find((r) => r.id === rowId);
    if (!row) return;
    const current = String(row.cells?.[colId] || "").trim();
    let inputEl = null;

    this._openMenuPopover({
      popoverKind: "person",
      anchorEl, anchorRect, width: "232px",
      focusOnClose: () => this._findCellEl(rowId, colId),
      build: (el, close) => {
        el.innerHTML = `<div class="pop-field"><input id="table-person-filter" name="person-filter" class="pop-input person-filter-input" type="text" placeholder="Filter or type name..." value="" aria-label="Person name" /></div><div class="person-list"></div>`;
        inputEl = el.querySelector(".person-filter-input");
        const listEl = el.querySelector(".person-list");
        let activeIdx = 0;

        const getOptions = () => {
          const q = inputEl.value.trim().toLowerCase();
          const seen = new Set();
          const list = [];
          for (const p of store.getPresence("studio")) {
            const key = p.name.toLowerCase();
            if (seen.has(key)) continue;
            seen.add(key);
            if (!q || key.includes(q) || (p.role || "").toLowerCase().includes(q)) {
              list.push({ name: p.name, role: p.role || "Member", color: sanitizeColor(p.color, p.id || p.name) });
            }
          }
          if (q && !list.some((item) => item.name.toLowerCase() === q)) {
            list.push({ name: inputEl.value.trim(), role: "Custom", color: sanitizeColor("", q), isCustom: true });
          }
          return list;
        };

        const commitPerson = (name) => {
          const trimmed = String(name || "").trim();
          if (row.cells[colId] !== trimmed) { row.cells[colId] = trimmed; this._persistRow(row); }
          this._renderBody();
          close({ restoreFocus: true });
        };

        const renderList = () => {
          const opts = getOptions();
          if (activeIdx >= opts.length) activeIdx = Math.max(0, opts.length - 1);
          listEl.innerHTML = opts
            .map((opt, idx) => {
              const hi = idx === activeIdx ? " is-highlighted" : "";
              const right = opt.name.toLowerCase() === current.toLowerCase()
                ? `<span class="pop-item-check">${icons.check(13)}</span>`
                : `<span class="pop-item-meta">${escapeHtml(opt.role)}</span>`;
              return `<button class="pop-item${hi}" type="button" data-person="${escapeHtml(opt.name)}" data-idx="${idx}"><span class="mini-avatar" style="background: ${escapeHtml(opt.color)}">${escapeHtml(initials(opt.name))}</span><span>${opt.isCustom ? `Assign "${escapeHtml(opt.name)}"` : escapeHtml(opt.name)}</span>${right}</button>`;
            })
            .join("");
        };

        renderList();
        inputEl.addEventListener("input", () => { activeIdx = 0; renderList(); });
        listEl.addEventListener("click", (e) => {
          const btn = e.target.closest(".pop-item[data-person]");
          if (btn) commitPerson(btn.dataset.person);
        });
        el.addEventListener("keydown", (e) => {
          const opts = getOptions();
          if (e.key === "ArrowDown" && opts.length > 0) { e.preventDefault(); activeIdx = (activeIdx + 1) % opts.length; renderList(); }
          else if (e.key === "ArrowUp" && opts.length > 0) { e.preventDefault(); activeIdx = (activeIdx - 1 + opts.length) % opts.length; renderList(); }
          else if (e.key === "Enter") {
            e.preventDefault();
            if (opts[activeIdx]) commitPerson(opts[activeIdx].name);
            else if (inputEl.value.trim()) commitPerson(inputEl.value.trim());
          } else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close({ restoreFocus: true }); }
        });
      },
    });
    inputEl?.focus();
  }

  _openColumnsPopover(anchorEl) {
    this._openMenuPopover({
      popoverKind: "columns", anchorEl, width: "224px", alignRight: true, activeBtn: this._els.btnColumns,
      build: (el) => {
        const renderList = () => {
          const visibleCount = this._visibleColumns().length;
          const rows = this._meta.columns
            .map((col) => {
              const checked = !col.hidden;
              const disabled = checked && visibleCount <= 1 ? " disabled" : "";
              return `<button class="col-toggle-row" type="button" data-col-id="${escapeHtml(col.id)}"${disabled}><span class="checkbox-btn${checked ? " is-checked" : ""}" aria-hidden="true">${checked ? icons.check(11) : ""}</span><span>${escapeHtml(col.label)}</span><span class="col-type-tag">${escapeHtml(col.type)}</span></button>`;
            })
            .join("");
          el.innerHTML = `<div class="pop-heading">Visible Columns</div>${rows}`;
        };

        renderList();
        el.addEventListener("click", (e) => {
          const row = e.target.closest(".col-toggle-row[data-col-id]");
          if (!row || row.hasAttribute("disabled")) return;
          const col = this._meta.columns.find((c) => c.id === row.dataset.colId);
          if (!col || (!col.hidden && this._visibleColumns().length <= 1)) return;
          col.hidden = !col.hidden;
          this._persistMeta();
          this._renderColumnsBadge();
          this._renderHeader();
          this._renderBody();
          renderList();
        });
      },
    });
  }

  _openAddColumnPopover(anchorEl) {
    let selectedType = "text";
    let nameInput = null;

    this._openMenuPopover({
      popoverKind: "add-column", anchorEl, width: "264px", alignRight: true, activeBtn: this._els.btnAddCol,
      build: (el, close) => {
        el.innerHTML = `
          <div class="pop-heading">New Column</div>
          <div class="pop-field">
            <input id="table-new-col-name" name="new-column-name" class="pop-input new-col-name" type="text" placeholder="Column name (e.g. Priority)" maxlength="40" aria-label="Column name" />
            <div class="seg-group" role="radiogroup" aria-label="Column type">
              ${COLUMN_TYPES.map((t) => `<button class="seg-btn${t.id === selectedType ? " is-active" : ""}" type="button" data-type="${t.id}">${t.label}</button>`).join("")}
            </div>
            <div class="pop-actions">
              <button class="btn new-col-cancel" type="button">Cancel</button>
              <button class="btn btn-primary new-col-submit" type="button">Add Column</button>
            </div>
          </div>
        `;
        nameInput = el.querySelector(".new-col-name");

        const submit = () => {
          const label = nameInput.value.trim();
          if (!label) { nameInput.focus(); return; }
          let id = slugify(label).slice(0, 20) || "col";
          if (this._meta.columns.some((c) => c.id === id)) id = makeId(id);
          this._meta.columns.push({ id, label, type: selectedType, width: DEFAULT_COL_WIDTH_BY_TYPE[selectedType] || 180, hidden: false });
          this._persistMeta();
          close();
          this._renderHeader();
          this._renderBody();
        };

        el.addEventListener("click", (e) => {
          const seg = e.target.closest(".seg-btn[data-type]");
          if (seg) {
            selectedType = seg.dataset.type;
            el.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("is-active", b.dataset.type === selectedType));
            return;
          }
          if (e.target.closest(".new-col-cancel")) close();
          else if (e.target.closest(".new-col-submit")) submit();
        });
        nameInput.addEventListener("keydown", (e) => {
          if (e.key === "Enter") { e.preventDefault(); submit(); }
          else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
        });
      },
    });
    nameInput?.focus();
  }

  _startColumnDrag(startEvent, colId, thEl) {
    const startX = startEvent.clientX;
    const col = this._meta.columns.find((c) => c.id === colId);
    if (!col) return;

    const thRect = thEl.getBoundingClientRect();
    const tableRect = this._els.table.getBoundingClientRect();
    const colRects = Array.from(this._els.thead.querySelectorAll("th.col-header[data-col-id]")).map((el) => ({
      colId: el.dataset.colId,
      rect: el.getBoundingClientRect(),
    }));

    let isDragging = false;
    let ghostEl = null;
    let dropLineEl = null;
    let dropIndex = -1;

    const computeDropTarget = (clientX) => {
      let bestIdx = 0;
      let bestDist = Infinity;
      let bestX = colRects[0]?.rect.left ?? clientX;
      for (let i = 0; i <= colRects.length; i += 1) {
        const edgeX = i < colRects.length ? colRects[i].rect.left : colRects[colRects.length - 1].rect.right;
        const dist = Math.abs(clientX - edgeX);
        if (dist < bestDist) { bestDist = dist; bestIdx = i; bestX = edgeX; }
      }
      return { idx: bestIdx, x: bestX };
    };

    const setSourceDim = (active) => {
      this.shadowRoot.querySelectorAll(`[data-col-id="${CSS.escape(colId)}"]`).forEach((el) => {
        if (el.tagName === "TH" || el.tagName === "TD") el.classList.toggle("is-drag-source", active);
      });
    };

    const onMove = (e) => {
      if (!isDragging) {
        if (Math.abs(e.clientX - startX) < DRAG_THRESHOLD_PX) return;
        isDragging = true;
        setSourceDim(true);
        ghostEl = document.createElement("div");
        ghostEl.className = "col-drag-ghost";
        ghostEl.innerHTML = `${icons.grip(12)}<span>${escapeHtml(col.label)}</span>`;
        this._els.dragLayer.appendChild(ghostEl);
        dropLineEl = document.createElement("div");
        dropLineEl.className = "col-drop-line";
        dropLineEl.style.top = `${Math.round(tableRect.top)}px`;
        dropLineEl.style.height = `${Math.round(tableRect.height)}px`;
        this._els.dragLayer.appendChild(dropLineEl);
      }
      e.preventDefault();
      ghostEl.style.left = `${Math.round(e.clientX)}px`;
      ghostEl.style.top = `${Math.round(thRect.top + thRect.height / 2)}px`;
      const target = computeDropTarget(e.clientX);
      dropIndex = target.idx;
      dropLineEl.style.left = `${Math.round(target.x - 1)}px`;
    };

    const onCancel = () => this._setMode({ kind: "idle" });

    const onUp = () => {
      const wasDragging = isDragging;
      const targetVisibleIdx = dropIndex;
      if (wasDragging) this._lastGestureEndAt = performance.now();
      this._setMode({ kind: "idle" });
      if (!wasDragging || targetVisibleIdx < 0) return;

      const visibleCols = this._visibleColumns();
      const fromVisibleIdx = visibleCols.findIndex((c) => c.id === colId);
      if (fromVisibleIdx < 0 || targetVisibleIdx === fromVisibleIdx || targetVisibleIdx === fromVisibleIdx + 1) return;

      const allCols = [...this._meta.columns];
      const [moved] = allCols.splice(allCols.findIndex((c) => c.id === colId), 1);
      const remainingVisible = allCols.filter((c) => !c.hidden);
      const adjustedVisibleIdx = targetVisibleIdx > fromVisibleIdx ? targetVisibleIdx - 1 : targetVisibleIdx;

      if (adjustedVisibleIdx >= remainingVisible.length) allCols.push(moved);
      else allCols.splice(allCols.findIndex((c) => c.id === remainingVisible[adjustedVisibleIdx].id), 0, moved);

      this._meta.columns = allCols;
      this._persistMeta();
      this._renderHeader();
      this._renderBody();
    };

    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onCancel);
      setSourceDim(false);
      this._els.dragLayer.innerHTML = "";
    };

    this._setMode({ kind: "dragging-col", colId, cleanup });
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onCancel);
  }

  _startColumnResize(startEvent, colId, handleEl) {
    startEvent.preventDefault();
    startEvent.stopPropagation();
    const col = this._meta.columns.find((c) => c.id === colId);
    if (!col) return;

    const startX = startEvent.clientX;
    const startWidth = col.width;
    const colEl = this._els.colgroup.querySelector(`col[data-col-id="${CSS.escape(colId)}"]`);
    handleEl.classList.add("is-resizing");

    const onMove = (e) => {
      col.width = clamp(Math.round(startWidth + (e.clientX - startX)), MIN_COL_WIDTH, MAX_COL_WIDTH);
      if (colEl) colEl.style.width = `${col.width}px`;
    };
    const onCancel = () => this._setMode({ kind: "idle" });
    const onUp = () => {
      this._lastGestureEndAt = performance.now();
      this._setMode({ kind: "idle" });
      this._persistMeta();
    };
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onCancel);
      handleEl.classList.remove("is-resizing");
    };

    this._setMode({ kind: "resizing-col", colId, cleanup });
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onCancel);
  }

  _startColumnRename(colId) {
    this._setMode({ kind: "renaming-col", colId });
    this._renderHeader();
  }

  _cycleSort(colId) {
    if (this._sort.colId !== colId) this._sort = { colId, dir: "asc" };
    else if (this._sort.dir === "asc") this._sort = { colId, dir: "desc" };
    else this._sort = { colId: null, dir: null };
    this._syncSortIcons();
    this._renderBody();
  }

  _handleAddRow() {
    this._setMode({ kind: "idle" });
    const maxOrder = this._rows.reduce((max, r) => Math.max(max, r.order), -1);
    const me = store.getMe();
    const cells = {};

    for (const col of this._meta.columns) {
      if (col.type === "status") cells[col.id] = this._statusFilter !== "All" ? this._statusFilter : "Draft";
      else if (col.type === "person") cells[col.id] = me.name;
      else if (col.type === "date") cells[col.id] = todayShortDate();
      else cells[col.id] = "";
    }

    const newRow = { id: makeId("row"), order: maxOrder + 1, cells };
    if (this._searchQuery.trim()) {
      this._searchQuery = "";
      this._els.searchInput.value = "";
      this._els.searchWrap.classList.remove("has-value");
    }

    this._rows.push(newRow);
    this._persistRow(newRow);
    this._renderFilters();
    this._renderHeaderSelectAll();

    const firstEditable =
      this._visibleColumns().find((c) => c.type === "text" || c.type === "date") || this._visibleColumns()[0];
    if (firstEditable) this._activateCell(newRow.id, firstEditable.id, null);
    else this._renderBody();
  }

  _toggleRowSelection(rowId) {
    if (this._selectedIds.has(rowId)) this._selectedIds.delete(rowId);
    else this._selectedIds.add(rowId);
    this._renderHeaderSelectAll();
    this._renderBody();
    this._renderBulkBar();
  }

  _toggleSelectAll() {
    const visible = this._visibleRows();
    const allSelected = visible.length > 0 && visible.every((r) => this._selectedIds.has(r.id));
    for (const r of visible) {
      if (allSelected) this._selectedIds.delete(r.id);
      else this._selectedIds.add(r.id);
    }
    this._renderHeaderSelectAll();
    this._renderBody();
    this._renderBulkBar();
  }

  _clearSelection() {
    if (this._selectedIds.size === 0) return;
    this._selectedIds.clear();
    if (this._mode.kind === "popover") this._setMode({ kind: "idle" });
    this._renderHeaderSelectAll();
    this._renderBody();
    this._renderBulkBar();
  }

  _bulkSetStatus(status) {
    const statusCol = this._statusColumn();
    if (!statusCol) return;
    let changed = false;
    for (const row of this._rows) {
      if (!this._selectedIds.has(row.id) || row.cells[statusCol.id] === status) continue;
      row.cells[statusCol.id] = status;
      this._persistRow(row, { skipLocalSave: true });
      changed = true;
    }
    if (changed) writeLocalJson(this._localRowsKey(), this._rows);
    this._renderFilters();
    this._renderBody();
  }

  _duplicateSelectedRows() {
    const selectedRows = this._rows.filter((r) => this._selectedIds.has(r.id));
    if (selectedRows.length === 0) return;
    let nextOrder = this._rows.reduce((max, r) => Math.max(max, r.order), -1) + 1;
    const nextSelection = new Set();

    for (const row of selectedRows) {
      const copy = { id: makeId("row"), order: nextOrder++, cells: { ...row.cells } };
      this._rows.push(copy);
      nextSelection.add(copy.id);
      this._persistRow(copy, { skipLocalSave: true });
    }
    writeLocalJson(this._localRowsKey(), this._rows);

    this._selectedIds = nextSelection;
    this._renderFilters();
    this._renderHeaderSelectAll();
    this._renderBody();
    this._renderBulkBar();
  }

  _deleteSelectedRows() {
    const ids = Array.from(this._selectedIds);
    if (ids.length === 0) return;
    this._rows = this._rows.filter((r) => !this._selectedIds.has(r.id));
    this._selectedIds.clear();
    if (this._mode.kind === "popover") this._setMode({ kind: "idle" });
    for (const id of ids) this._deleteRowFromDb(id, { skipLocalSave: true });
    writeLocalJson(this._localRowsKey(), this._rows);
    this._renderFilters();
    this._renderHeaderSelectAll();
    this._renderBody();
    this._renderBulkBar();
  }

  _resetFilters() {
    this._searchQuery = "";
    this._statusFilter = "All";
    this._els.searchInput.value = "";
    this._els.searchWrap.classList.remove("has-value");
    this._renderFilters();
    this._renderHeaderSelectAll();
    this._renderBody();
  }

  _onGlobalKeyDown(e) {
    if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
      if (isOverlayOpen()) return;
      const path = typeof e.composedPath === "function" ? e.composedPath() : [e.target];
      if (path.some((node) => isEditableTarget(node))) return;
      e.preventDefault();
      this.focusSearch();
      return;
    }

    if (e.key === "Escape") {
      if (e.defaultPrevented) return;
      if (this._mode.kind === "popover") {
        e.preventDefault();
        this._setMode({ kind: "idle" });
        return;
      }
      if (this._mode.kind === "idle" && this._selectedIds.size > 0) {
        e.preventDefault();
        this._clearSelection();
      }
    }
  }

  _onGlobalPointerDown(e) {
    if (this._mode.kind !== "popover") return;
    const path = typeof e.composedPath === "function" ? e.composedPath() : [e.target];
    if (path.includes(this._mode.el)) return;
    if (this._mode.anchorEl && path.includes(this._mode.anchorEl)) return;
    this._setMode({ kind: "idle" });
  }
}

if (typeof customElements !== "undefined" && !customElements.get("twenty-table")) {
  customElements.define("twenty-table", TwentyTable);
}

export default TwentyTable;
