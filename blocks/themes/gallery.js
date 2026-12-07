/**
 * twenty.sh Studio Kit: <twenty-theme-gallery>
 * Live W3C DTCG theme bento gallery with per-card local token scoping
 * and a multi-view specimen flipper. Zero hardcoded themes.
 */

import { themeRegistry } from "./dtcg.js";
import { check, search, send, sliders } from "../icons/index.js";
import { SHARED_BASE_CSS, rovingKeyIndex } from "../shared/dom.js";

const DEFAULT_VIEW = "controls";

const SPECIMEN_VIEWS = Object.freeze([
  { id: "controls", label: "Controls" },
  { id: "message", label: "Message" },
  { id: "row", label: "Row" },
]);

const STYLES = `
  ${SHARED_BASE_CSS}

  :host {
    display: block;
    font-family: var(--sans);
    color: var(--ink);
  }

  .gallery {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .header-count {
    font-size: 12.5px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }

  .flipper {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 3px;
    margin-left: auto;
    border-radius: var(--r-pill, 999px);
    background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line);
    user-select: none;
    -webkit-user-select: none;
  }

  .flip-btn {
    margin: 0;
    padding: 6px 11px;
    border: var(--border-w, 1px) solid transparent;
    border-radius: var(--r-pill, 999px);
    background: transparent;
    color: var(--muted);
    font: 500 12px/1 var(--sans);
    letter-spacing: -0.005em;
    cursor: pointer;
    transition:
      color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      background-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      box-shadow var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }

  .flip-btn:hover {
    color: var(--ink-2);
  }

  .flip-btn[aria-selected="true"] {
    background: var(--surface);
    color: var(--ink);
    border-color: var(--line-strong);
    box-shadow: var(--shadow-sm), var(--bevel);
  }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 14px;
  }

  .empty {
    padding: 24px;
    border: var(--border-w, 1px) solid var(--line);
    border-radius: var(--r-lg, 16px);
    background: var(--surface);
    color: var(--muted);
    font-size: 13px;
    text-align: center;
  }

  /* Theme Bento Card (locally-scoped DTCG variables per card) */
  .card {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    overflow: hidden;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    border: var(--border-w, 1px) solid var(--line);
    border-radius: var(--r-lg, 16px);
    box-shadow: var(--shadow-sm), var(--bevel);
    cursor: pointer;
    user-select: none;
    -webkit-user-select: none;
    transition:
      transform var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      box-shadow var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }

  /* Lightweight per-card grain sheen keyed to --grain-opacity */
  .card::before {
    content: "";
    position: absolute;
    inset: 0;
    pointer-events: none;
    z-index: 2;
    opacity: var(--grain-opacity, 0);
    background-image: var(
      --grain-image,
      repeating-radial-gradient(circle at 0 0, rgba(127, 127, 127, 0.25) 0 1px, transparent 1px 3px)
    );
  }

  .card > * {
    position: relative;
    z-index: 1;
  }

  .card:hover {
    border-color: var(--line-strong);
    box-shadow: var(--shadow-md), var(--bevel);
  }

  .card:active {
    transform: translateY(1px);
  }

  .card.is-active {
    border-color: var(--accent);
    box-shadow: 0 0 0 1px var(--accent), var(--shadow-md), var(--bevel);
  }

  .card-top {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    padding: 2px 2px 0;
    min-height: 20px;
  }

  .card-name {
    margin: 0;
    font-family: var(--display-font);
    font-weight: var(--display-weight, 500);
    letter-spacing: var(--display-tracking, -0.02em);
    font-size: 15.5px;
    line-height: 1.2;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .active-badge {
    flex-shrink: 0;
    color: var(--accent);
    font-size: 12px;
    font-weight: 500;
    line-height: 1;
    opacity: 0;
    transform: translateY(-1px);
    transition:
      opacity var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      transform var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }

  .card.is-active .active-badge {
    opacity: 1;
    transform: translateY(0);
  }

  .stage {
    flex: 1;
    display: flex;
    flex-direction: column;
    justify-content: center;
    min-height: 108px;
    padding: 12px;
    background: var(--surface);
    border: var(--border-w, 1px) solid var(--line);
    border-radius: var(--r-md, 12px);
    box-shadow: var(--shadow-sm), var(--bevel);
  }

  .spec-col {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .spec-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
  }

  .spec-title {
    font-family: var(--display-font);
    font-weight: var(--display-weight, 500);
    letter-spacing: var(--display-tracking, -0.02em);
    font-size: 14.5px;
    line-height: 1.2;
    color: var(--ink);
  }

  .spec-pill {
    display: inline-flex;
    align-items: center;
    padding: 3px 7px;
    border-radius: var(--r-pill, 999px);
    font-size: 11px;
    font-weight: 600;
    line-height: 1;
    white-space: nowrap;
  }

  .spec-pill.ok {
    background: var(--ok-bg);
    color: var(--ok);
  }

  .spec-pill.info {
    background: var(--info-bg);
    color: var(--info);
  }

  .spec-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .spec-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 6px 11px;
    border-radius: var(--r-sm, 8px);
    font-size: 12px;
    font-weight: 500;
    line-height: 1;
  }

  .spec-btn.primary {
    border: var(--border-w, 1px) solid var(--accent);
    background: var(--accent);
    color: var(--accent-ink);
    box-shadow: var(--shadow-sm);
  }

  .spec-btn.secondary {
    border: var(--border-w, 1px) solid var(--line-strong);
    background: var(--surface-2);
    color: var(--ink);
    box-shadow: var(--bevel);
  }

  .spec-icons {
    display: flex;
    align-items: center;
    gap: 10px;
    padding-top: 8px;
    border-top: var(--border-w, 1px) solid var(--line);
    color: var(--ink-2);
  }

  .spec-icons svg,
  .spec-reaction svg {
    display: block;
  }

  .spec-msg-author {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--ink);
  }

  .spec-msg-time {
    font-family: var(--mono);
    font-size: 10.5px;
    font-variant-numeric: tabular-nums;
    color: var(--muted);
  }

  .spec-msg-body {
    margin: 0;
    font-size: 12.5px;
    line-height: 1.45;
    color: var(--ink-2);
  }

  .spec-chip {
    display: inline-flex;
    align-items: center;
    padding: 1px 6px;
    border-radius: var(--r-sm, 6px);
    background: var(--accent-soft);
    color: var(--accent);
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    line-height: 1.3;
  }

  .spec-reaction {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    width: fit-content;
    padding: 3px 7px;
    border-radius: var(--r-pill, 999px);
    background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line);
    color: var(--ink-2);
    font-family: var(--mono);
    font-size: 11px;
    font-variant-numeric: tabular-nums;
    line-height: 1;
  }

  .spec-reaction svg {
    color: var(--accent);
  }

  .spec-row-head,
  .spec-row-item {
    display: grid;
    grid-template-columns: 1fr auto auto;
    align-items: center;
    gap: 10px;
  }

  .spec-row-head {
    padding-bottom: 6px;
    border-bottom: var(--border-w, 1px) solid var(--line);
    font-family: var(--mono);
    font-size: 10px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--muted);
  }

  .spec-row-item {
    padding: 8px 9px;
    border-radius: var(--r-sm, 8px);
    background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line);
  }

  .spec-row-title {
    font-size: 12.5px;
    font-weight: 500;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .spec-monogram {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--r-pill, 999px);
    background: var(--surface);
    border: var(--border-w, 1px) solid var(--line-strong);
    color: var(--ink-2);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 600;
    line-height: 1;
  }

  @media (max-width: 640px) {
    .grid {
      grid-template-columns: 1fr;
    }

    .flip-btn {
      min-height: 38px;
      padding: 8px 14px;
    }
  }
`;

function renderSpecimenHtml(view) {
  if (view === "message") {
    return `
      <div class="spec-col">
        <div class="spec-head">
          <span class="spec-msg-author">Grace Hopper</span>
          <span class="spec-msg-time">14:22</span>
        </div>
        <p class="spec-msg-body">
          Shared the updated proofs in <span class="spec-chip">#craft</span> for review.
        </p>
        <span class="spec-reaction">${check(12)}<span>4</span></span>
      </div>
    `;
  }

  if (view === "row") {
    return `
      <div class="spec-col">
        <div class="spec-row-head">
          <span>Feature</span>
          <span>Status</span>
          <span>Owner</span>
        </div>
        <div class="spec-row-item">
          <span class="spec-row-title">Studio Specimen Sheet</span>
          <span class="spec-pill info">Shipped</span>
          <span class="spec-monogram">GH</span>
        </div>
      </div>
    `;
  }

  return `
    <div class="spec-col">
      <div class="spec-head">
        <span class="spec-title">Studio Sheet</span>
        <span class="spec-pill ok">Synced</span>
      </div>
      <div class="spec-actions">
        <span class="spec-btn primary">Publish</span>
        <span class="spec-btn secondary">Preview</span>
      </div>
      <div class="spec-icons">${search(15)}${sliders(15)}${send(15)}</div>
    </div>
  `;
}

class TwentyThemeGallery extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._mounted = false;
    this._view = DEFAULT_VIEW;
    this._cards = new Map();
    this._flipButtons = new Map();
    this._lastThemes = [];
    this._gridEl = null;
    this._countEl = null;
    this._unsubRegistry = null;

    this._onGridClick = this._onGridClick.bind(this);
    this._onGridKeydown = this._onGridKeydown.bind(this);
    this._onFlipClick = this._onFlipClick.bind(this);
    this._onFlipKeydown = this._onFlipKeydown.bind(this);
    this._syncFromRegistry = this._syncFromRegistry.bind(this);
  }

  connectedCallback() {
    if (!this._mounted) {
      this._buildShell();
      this._mounted = true;
    }
    this._unsubRegistry = themeRegistry.subscribe(this._syncFromRegistry);
    this._syncFromRegistry();
  }

  disconnectedCallback() {
    if (this._unsubRegistry) {
      this._unsubRegistry();
      this._unsubRegistry = null;
    }
  }

  _buildShell() {
    const style = document.createElement("style");
    style.textContent = STYLES;

    const root = document.createElement("div");
    root.className = "gallery";

    const header = document.createElement("div");
    header.className = "header";

    const count = document.createElement("span");
    count.className = "header-count";
    this._countEl = count;

    const flipper = document.createElement("div");
    flipper.className = "flipper";
    flipper.setAttribute("role", "tablist");
    flipper.setAttribute("aria-label", "Specimen view");

    for (const item of SPECIMEN_VIEWS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "flip-btn";
      btn.dataset.view = item.id;
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", item.id === this._view ? "true" : "false");
      btn.tabIndex = item.id === this._view ? 0 : -1;
      btn.textContent = item.label;
      flipper.appendChild(btn);
      this._flipButtons.set(item.id, btn);
    }

    flipper.addEventListener("click", this._onFlipClick);
    flipper.addEventListener("keydown", this._onFlipKeydown);
    header.append(count, flipper);

    const grid = document.createElement("div");
    grid.className = "grid";
    grid.setAttribute("role", "radiogroup");
    grid.setAttribute("aria-label", "Theme gallery");
    grid.addEventListener("click", this._onGridClick);
    grid.addEventListener("keydown", this._onGridKeydown);
    this._gridEl = grid;

    root.append(header, grid);
    this.shadowRoot.append(style, root);
  }

  _syncFromRegistry() {
    const themes = themeRegistry.list();
    if (this._countEl) {
      this._countEl.textContent = `${themes.length} ${themes.length === 1 ? "palette" : "palettes"}`;
    }

    const sameThemes =
      this._lastThemes.length === themes.length &&
      themes.every((theme, idx) => theme === this._lastThemes[idx]);

    if (!sameThemes) {
      this._renderCards(themes);
      this._lastThemes = themes;
    }

    const current = themeRegistry.current();
    const activeId =
      themes.length === 0 ? null : current && this._cards.has(current) ? current : themes[0].id;
    this._syncActiveCard(activeId);
  }

  _renderCards(themes) {
    if (!this._gridEl) return;
    this._gridEl.textContent = "";
    this._cards.clear();

    if (themes.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "No themes loaded yet.";
      this._gridEl.appendChild(empty);
      return;
    }

    for (const theme of themes) {
      const card = document.createElement("article");
      card.className = "card";
      card.dataset.themeId = theme.id;
      card.setAttribute("role", "radio");
      card.setAttribute("aria-checked", "false");
      card.setAttribute("aria-label", `${theme.name} theme`);
      card.tabIndex = -1;
      card.style.colorScheme = theme.colorScheme;

      for (const [k, v] of Object.entries(theme.vars)) {
        card.style.setProperty(k, v);
      }

      const top = document.createElement("div");
      top.className = "card-top";

      const name = document.createElement("h3");
      name.className = "card-name";
      name.textContent = theme.name;

      const badge = document.createElement("span");
      badge.className = "active-badge";
      badge.textContent = "Active";
      badge.setAttribute("aria-hidden", "true");

      top.append(name, badge);

      const stage = document.createElement("div");
      stage.className = "stage";
      stage.innerHTML = renderSpecimenHtml(this._view);

      card.append(top, stage);
      this._gridEl.appendChild(card);
      this._cards.set(theme.id, { card, stage });
    }
  }

  _syncActiveCard(activeId) {
    if (!activeId) return;
    for (const [id, entry] of this._cards.entries()) {
      const isActive = id === activeId;
      entry.card.classList.toggle("is-active", isActive);
      entry.card.setAttribute("aria-checked", isActive ? "true" : "false");
      entry.card.tabIndex = isActive ? 0 : -1;
    }
  }

  _setSpecimenView(nextView) {
    if (!nextView || nextView === this._view || !this._flipButtons.has(nextView)) return;
    this._view = nextView;

    for (const [id, btn] of this._flipButtons.entries()) {
      const isSelected = id === nextView;
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
      btn.tabIndex = isSelected ? 0 : -1;
    }

    const html = renderSpecimenHtml(nextView);
    for (const entry of this._cards.values()) {
      entry.stage.innerHTML = html;
    }
  }

  _onFlipClick(event) {
    const btn = event.target.closest("button[data-view]");
    if (btn) this._setSpecimenView(btn.dataset.view);
  }

  _onFlipKeydown(event) {
    const ids = SPECIMEN_VIEWS.map((item) => item.id);
    const nextIdx = rovingKeyIndex(event.key, ids.indexOf(this._view), ids.length);
    if (nextIdx === -1) return;

    event.preventDefault();
    const nextView = ids[nextIdx];
    this._setSpecimenView(nextView);
    this._flipButtons.get(nextView)?.focus();
  }

  _onGridClick(event) {
    const card = event.target.closest("[data-theme-id]");
    const id = card?.dataset.themeId;
    if (id && id !== themeRegistry.current()) {
      themeRegistry.apply(id);
    }
  }

  _onGridKeydown(event) {
    const card = event.target.closest("[data-theme-id]");
    if (!card) return;

    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      const id = card.dataset.themeId;
      if (id && id !== themeRegistry.current()) themeRegistry.apply(id);
      return;
    }

    const ids = Array.from(this._cards.keys());
    const nextIdx = rovingKeyIndex(event.key, ids.indexOf(card.dataset.themeId), ids.length);
    if (nextIdx === -1) return;

    event.preventDefault();
    const nextId = ids[nextIdx];
    themeRegistry.apply(nextId);
    this._cards.get(nextId)?.card.focus();
  }
}

if (!customElements.get("twenty-theme-gallery")) {
  customElements.define("twenty-theme-gallery", TwentyThemeGallery);
}

export { TwentyThemeGallery };
