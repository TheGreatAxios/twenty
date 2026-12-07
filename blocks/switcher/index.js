/**
 * twenty.sh Studio Kit: <twenty-switcher>
 * Command palette and app switcher (Cmd+K / Ctrl+K) with grouped apps, actions,
 * keyboard navigation, and focus trap.
 */

import { themeRegistry } from "../themes/dtcg.js";
import { icons } from "../icons/index.js";
import { currentAppSlug, listVisibleApps, resolveAppUrl } from "../triggers/index.js";
import { SHARED_BASE_CSS, escapeHtml, readStorage, writeStorage } from "../shared/dom.js";

const DOCK_VISIBLE_KEY = "twenty:dock-visible";

const STYLES = `
  ${SHARED_BASE_CSS}
  :host { display: inline-flex; vertical-align: middle; font-family: var(--sans); }

  .trigger {
    display: inline-flex; align-items: center; gap: 8px; margin: 0; padding: 5px 8px 5px 12px;
    border-radius: var(--r-pill, 999px); background: var(--surface);
    border: var(--border-w, 1px) solid var(--line); box-shadow: var(--shadow-sm), var(--bevel);
    color: var(--ink); font: 500 12.5px/1 var(--sans); letter-spacing: -0.005em;
    cursor: pointer; user-select: none; -webkit-user-select: none;
    transition: background-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      transform var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .trigger:hover { background: var(--surface-2); border-color: var(--line-strong); }
  .trigger:active { transform: translateY(0.5px); }

  .kbd {
    display: inline-flex; align-items: center; gap: 2px; padding: 2px 6px;
    border-radius: var(--r-pill, 999px); background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line); color: var(--muted);
    font: 500 10.5px/1.2 var(--mono);
  }
  .kbd svg { display: block; flex-shrink: 0; }

  .overlay {
    position: fixed; inset: 0; z-index: 9000; display: flex; align-items: flex-start; justify-content: center;
    padding: clamp(56px, 12vh, 120px) 16px 24px; background: rgba(15, 13, 11, 0.34);
    backdrop-filter: blur(4px); -webkit-backdrop-filter: blur(4px);
    opacity: 0; visibility: hidden; pointer-events: none;
    transition: opacity var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)), visibility 0s linear var(--med, 240ms);
  }
  .overlay[data-open="true"] {
    opacity: 1; visibility: visible; pointer-events: auto;
    transition: opacity var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)), visibility 0s linear 0s;
  }

  .dialog {
    width: 100%; max-width: 520px; border-radius: var(--r-xl, 18px); overflow: hidden;
    background: color-mix(in srgb, var(--surface) 88%, transparent);
    backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px);
    border: var(--border-w, 1px) solid var(--line-strong); box-shadow: var(--shadow-lg), var(--bevel);
    color: var(--ink); transform: translateY(-8px) scale(0.98); opacity: 0;
    transition: transform var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      opacity var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .overlay[data-open="true"] .dialog { transform: translateY(0) scale(1); opacity: 1; }

  .search-row {
    display: flex; align-items: center; gap: 10px; padding: 13px 16px;
    border-bottom: var(--border-w, 1px) solid var(--line);
  }
  .search-icon { display: inline-flex; color: var(--muted); flex-shrink: 0; }
  .search-input {
    flex: 1; min-width: 0; border: 0; outline: none; box-shadow: none; background: transparent;
    color: var(--ink); font: 14.5px/1.35 var(--sans); caret-color: var(--accent);
  }
  .search-input:focus-visible { outline: none; box-shadow: none; }
  .search-input::placeholder { color: var(--muted); }

  .clear-btn {
    display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px;
    padding: 0; border: 0; border-radius: var(--r-sm, 6px); background: transparent;
    color: var(--muted); cursor: pointer;
    transition: background-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .clear-btn:hover { background: var(--surface-2); color: var(--ink); }

  .list { max-height: min(52vh, 360px); overflow-y: auto; padding: 8px; overscroll-behavior: contain; }
  .group-label {
    padding: 8px 10px 4px; font-size: 11px; font-weight: 600; letter-spacing: 0.04em;
    text-transform: uppercase; color: var(--muted); user-select: none;
  }
  .group-label:first-child { padding-top: 4px; }

  .item {
    display: flex; align-items: center; gap: 10px; width: 100%; margin: 0; padding: 9px 10px;
    border: 0; border-radius: var(--r-md, 10px); background: transparent; color: inherit;
    font: inherit; text-align: left; text-decoration: none; cursor: pointer; user-select: none;
    transition: background-color 90ms var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .item.active { background: var(--surface-2); box-shadow: inset 0 0 0 var(--border-w, 1px) var(--line); }

  .item-glyph {
    display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px;
    border-radius: var(--r-sm, 6px); background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line); color: var(--ink-2); flex-shrink: 0;
  }
  .item.active .item-glyph { background: var(--surface); color: var(--ink); }

  .item-body { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 1px; }
  .item-label, .item-sub { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .item-label { font-size: 13.5px; font-weight: 500; line-height: 1.3; color: var(--ink); }
  .item-sub { font-size: 11.5px; line-height: 1.25; color: var(--muted); }

  .item-meta { display: inline-flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .pill {
    padding: 2px 7px; border-radius: var(--r-pill, 999px); background: var(--accent-soft);
    color: var(--accent); font-size: 11px; font-weight: 600; line-height: 1.3;
  }
  .hint-host { font-family: var(--mono); font-size: 11px; color: var(--muted); }
  .item-arrow {
    display: inline-flex; color: var(--muted); opacity: 0; transform: translateX(-2px);
    transition: opacity var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      transform var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .item.active .item-arrow { opacity: 1; transform: translateX(0); }

  .empty { padding: 28px 16px; text-align: center; color: var(--muted); font-size: 13px; }
  .footer {
    display: flex; align-items: center; gap: 14px; flex-wrap: wrap; padding: 9px 14px;
    border-top: var(--border-w, 1px) solid var(--line);
    background: color-mix(in srgb, var(--surface-2) 55%, transparent);
    color: var(--muted); font-size: 11.5px; user-select: none;
  }
  .hint { display: inline-flex; align-items: center; gap: 5px; }
  .keycap {
    display: inline-flex; align-items: center; justify-content: center; min-width: 18px; height: 18px;
    padding: 0 5px; border-radius: 5px; background: var(--surface);
    border: var(--border-w, 1px) solid var(--line-strong); box-shadow: 0 1px 0 var(--line);
    color: var(--ink-2); font: 10px/1 var(--mono);
  }
`;

function titleFromSlug(slug) {
  return String(slug || "App")
    .split(/[-_.]+/)
    .filter(Boolean)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join(" ");
}

function fallbackCurrentApp() {
  const slug = currentAppSlug() || "app";
  const url = typeof location !== "undefined" ? `${location.origin}/` : "/";
  return [{ slug, url, visibility: "current", exportCount: 0, exportNames: [] }];
}

function isCurrentApp(slug) {
  if (typeof location === "undefined") return false;
  return location.hostname === `${slug}.localhost` || currentAppSlug() === slug;
}

function jumpToElement(selector, focusSelector) {
  const el = document.querySelector(selector);
  if (!el) return false;
  el.scrollIntoView({ behavior: "smooth", block: "center" });
  setTimeout(() => {
    if (selector === "twenty-chat" && typeof el.focusComposer === "function") {
      el.focusComposer();
      return;
    }
    el.shadowRoot?.querySelector(focusSelector)?.focus?.({ preventScroll: true });
  }, 180);
  return true;
}

class TwentySwitcher extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._mounted = false;
    this._isOpen = false;
    this._query = "";
    this._filtered = [];
    this._activeIndex = 0;
    this._itemEls = [];
    this._lastPointer = { x: -1, y: -1 };
    this._returnFocusEl = null;
    this._unsubRegistry = null;
    this._apps = fallbackCurrentApp();
    this._els = {};

    this._onGlobalKeydown = this._onGlobalKeydown.bind(this);
    this._onDialogKeydown = this._onDialogKeydown.bind(this);
    this._onInput = this._onInput.bind(this);
    this._onOverlayClick = this._onOverlayClick.bind(this);
    this._onListClick = this._onListClick.bind(this);
    this._onListPointerMove = this._onListPointerMove.bind(this);
    this._rerenderIfOpen = this._rerenderIfOpen.bind(this);
  }

  connectedCallback() {
    if (!this._mounted) {
      this._buildShell();
      this._mounted = true;
    }
    window.addEventListener("keydown", this._onGlobalKeydown);
    window.addEventListener("twenty:dock-change", this._rerenderIfOpen);
    this._unsubRegistry = themeRegistry.subscribe(this._rerenderIfOpen);
    this._refreshApps();
  }

  disconnectedCallback() {
    this.close({ restoreFocus: false });
    window.removeEventListener("keydown", this._onGlobalKeydown);
    window.removeEventListener("twenty:dock-change", this._rerenderIfOpen);
    if (this._unsubRegistry) {
      this._unsubRegistry();
      this._unsubRegistry = null;
    }
  }

  async _refreshApps({ force = false } = {}) {
    const discovered = await listVisibleApps({ force });
    const nextApps = discovered.length > 0 ? discovered : fallbackCurrentApp();
    if (JSON.stringify(nextApps) === JSON.stringify(this._apps)) return;
    this._apps = nextApps;
    if (this._isOpen) this._renderList();
  }

  open() {
    if (this._isOpen) return;
    this._returnFocusEl =
      document.activeElement && document.activeElement !== document.body
        ? document.activeElement
        : this._els.trigger;
    this._isOpen = true;
    this._query = "";
    this._activeIndex = 0;
    this._els.input.value = "";
    this._els.clearBtn.hidden = true;
    this._renderList();
    this._refreshApps();
    this._els.overlay.dataset.open = "true";
    this._els.overlay.setAttribute("aria-hidden", "false");
    this._els.trigger.setAttribute("aria-expanded", "true");
    requestAnimationFrame(() => this._els.input.focus());
  }

  close({ restoreFocus = true } = {}) {
    if (!this._isOpen) return;
    this._isOpen = false;
    this._els.overlay.dataset.open = "false";
    this._els.overlay.setAttribute("aria-hidden", "true");
    this._els.trigger.setAttribute("aria-expanded", "false");
    if (restoreFocus) {
      const target = this._returnFocusEl || this._els.trigger;
      target?.focus?.();
    }
    this._returnFocusEl = null;
  }

  _buildShell() {
    this.shadowRoot.innerHTML = `
      <style>${STYLES}</style>
      <button type="button" class="trigger" aria-haspopup="dialog" aria-expanded="false" aria-label="Open app switcher and command palette">
        <span>Apps</span><span class="kbd" aria-hidden="true">${icons.command(12)}<span>K</span></span>
      </button>
      <div class="overlay" data-open="false" aria-hidden="true">
        <div class="dialog" role="dialog" aria-modal="true" aria-label="Command palette">
          <div class="search-row">
            <span class="search-icon" aria-hidden="true">${icons.search(15)}</span>
            <input id="switcher-search-input" name="switcher-search" type="text" class="search-input"
              placeholder="Jump to app or run action..." aria-label="Jump to app or run action"
              autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true"
              aria-autocomplete="list" aria-controls="switcher-listbox" />
            <button type="button" class="clear-btn" hidden aria-label="Clear search">${icons.x(13)}</button>
          </div>
          <div id="switcher-listbox" class="list" role="listbox" aria-label="Command palette results"></div>
          <div class="footer">
            <span class="hint"><span class="keycap">↑↓</span><span>Navigate</span></span>
            <span class="hint"><span class="keycap">↵</span><span>Open</span></span>
            <span class="hint"><span class="keycap">Esc</span><span>Close</span></span>
          </div>
        </div>
      </div>
    `;

    const r = this.shadowRoot;
    this._els = {
      trigger: r.querySelector(".trigger"),
      overlay: r.querySelector(".overlay"),
      dialog: r.querySelector(".dialog"),
      input: r.querySelector(".search-input"),
      clearBtn: r.querySelector(".clear-btn"),
      list: r.querySelector(".list"),
    };

    this._els.trigger.addEventListener("click", () => this.open());
    this._els.overlay.addEventListener("click", this._onOverlayClick);
    this._els.dialog.addEventListener("keydown", this._onDialogKeydown);
    this._els.input.addEventListener("input", this._onInput);
    this._els.list.addEventListener("click", this._onListClick);
    this._els.list.addEventListener("pointermove", this._onListPointerMove);
    this._els.clearBtn.addEventListener("click", () => {
      this._query = "";
      this._els.input.value = "";
      this._els.clearBtn.hidden = true;
      this._activeIndex = 0;
      this._renderList();
      this._els.input.focus();
    });
  }

  _buildItems() {
    const activeTheme = themeRegistry.current();
    const items = [];

    for (const app of this._apps) {
      const current = isCurrentApp(app.slug);
      const url = resolveAppUrl(app.slug, app.url);
      const label = titleFromSlug(app.slug);
      const exportNote =
        app.exportCount > 0 ? ` · ${app.exportCount} ${app.exportCount === 1 ? "export" : "exports"}` : "";
      items.push({
        id: `app-${app.slug}`,
        group: "Apps",
        label,
        subtitle: app.visibility === "current" ? "Current origin" : `${app.visibility}${exportNote}`,
        href: current ? null : url,
        isCurrent: current,
        hostHint: `#${app.slug}`,
        badge: current ? "Current" : "",
        iconHtml: app.exportCount > 0 ? icons.columns(14) : icons.file(14),
        keywords: `${label} ${app.slug} ${app.visibility} ${(app.exportNames || []).join(" ")}`,
        run: () => {
          this.close({ restoreFocus: false });
          if (current) window.scrollTo({ top: 0, behavior: "smooth" });
          else window.location.assign(url);
        },
      });
    }

    for (const theme of themeRegistry.list()) {
      items.push({
        id: `theme-${theme.id}`,
        group: "Actions",
        label: `Switch to ${theme.name}`,
        subtitle: theme.colorScheme === "dark" ? "Dark palette" : "Light palette",
        badge: activeTheme === theme.id ? "Active" : "",
        iconHtml: icons.sliders(14),
        keywords: `theme ${theme.id} ${theme.name} ${theme.shortName} ${theme.colorScheme}`,
        run: () => {
          themeRegistry.apply(theme.id);
          this.close({ restoreFocus: true });
        },
      });
    }

    const chatEl = document.querySelector("twenty-chat");
    if (chatEl) {
      const chatRoom = chatEl.getAttribute("room") || "craft";
      items.push({
        id: "action-jump-chat",
        group: "Actions",
        label: `Jump to #${chatRoom} chat`,
        subtitle: "Scroll to conversation & focus composer",
        iconHtml: icons.send(14),
        keywords: `jump chat ${chatRoom} message conversation composer focus`,
        run: () => {
          const jumped = jumpToElement("twenty-chat", 'textarea, input[type="text"], [contenteditable="true"]');
          this.close({ restoreFocus: !jumped });
        },
      });
    }

    if (document.querySelector("twenty-table")) {
      items.push({
        id: "action-jump-table",
        group: "Actions",
        label: "Jump to Table",
        subtitle: "Scroll to table",
        iconHtml: icons.columns(14),
        keywords: "jump table grid rows tasks roadmap",
        run: () => {
          const jumped = jumpToElement("twenty-table", "input, button");
          this.close({ restoreFocus: !jumped });
        },
      });
    }

    const dock = document.querySelector("twenty-dock");
    if (dock) {
      const dockShown =
        typeof dock.isVisible === "boolean" ? dock.isVisible : readStorage(DOCK_VISIBLE_KEY) !== "false";
      items.push({
        id: "toggle-dock",
        group: "Toggles",
        label: "Toggle Chat Dock",
        subtitle: "Show or hide floating carry-anywhere chat",
        hostHint: "⌘.",
        badge: dockShown ? "Shown" : "Hidden",
        iconHtml: icons.send(14),
        keywords: "toggle chat dock floating hide show",
        run: () => {
          if (typeof dock.setVisible === "function") dock.setVisible(!dockShown);
          else writeStorage(DOCK_VISIBLE_KEY, !dockShown ? "true" : "false");
          this.close({ restoreFocus: true });
        },
      });
    }

    return items;
  }

  _filterItems(query) {
    const all = this._buildItems();
    const tokens = String(query || "").trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) return all;
    return all.filter((item) => {
      const haystack = `${item.group} ${item.label} ${item.keywords}`.toLowerCase();
      return tokens.every((token) => haystack.includes(token));
    });
  }

  _renderList() {
    this._filtered = this._filterItems(this._query);
    if (this._activeIndex >= this._filtered.length) this._activeIndex = 0;

    if (this._filtered.length === 0) {
      this._itemEls = [];
      this._els.list.innerHTML = `<div class="empty">No commands matching "${escapeHtml(this._query.trim())}"</div>`;
      this._els.input.removeAttribute("aria-activedescendant");
      return;
    }

    let lastGroup = "";
    const parts = [];
    this._filtered.forEach((item, index) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        parts.push(`<div class="group-label" role="presentation" aria-hidden="true">${escapeHtml(item.group)}</div>`);
      }
      const isLink = Boolean(item.href) && !item.isCurrent;
      const isActive = index === this._activeIndex;
      const tag = isLink ? "a" : "button";
      const attrs = isLink ? `href="${escapeHtml(item.href)}"` : 'type="button"';
      const hostHtml = item.hostHint ? `<span class="hint-host">${escapeHtml(item.hostHint)}</span>` : "";
      const pillHtml = item.badge ? `<span class="pill">${escapeHtml(item.badge)}</span>` : "";
      parts.push(`
        <${tag} ${attrs} id="switcher-opt-${escapeHtml(item.id)}" class="item${isActive ? " active" : ""}"
          data-index="${index}" tabindex="-1" role="option" aria-selected="${isActive}">
          <span class="item-glyph" aria-hidden="true">${item.iconHtml || ""}</span>
          <span class="item-body">
            <span class="item-label">${escapeHtml(item.label)}</span>
            <span class="item-sub">${escapeHtml(item.subtitle)}</span>
          </span>
          <span class="item-meta">${hostHtml}${pillHtml}<span class="item-arrow">${icons.chevronRight(13)}</span></span>
        </${tag}>
      `);
    });

    this._els.list.innerHTML = parts.join("");
    this._itemEls = Array.from(this._els.list.querySelectorAll(".item[data-index]"));
    this._syncActiveDescendant();
  }

  _setActiveIndex(nextIndex, { scroll = false } = {}) {
    const count = this._itemEls.length;
    if (count === 0) return;
    const wrapped = ((nextIndex % count) + count) % count;
    if (wrapped === this._activeIndex) return;

    const prevEl = this._itemEls[this._activeIndex];
    if (prevEl) {
      prevEl.classList.remove("active");
      prevEl.setAttribute("aria-selected", "false");
    }

    this._activeIndex = wrapped;
    const nextEl = this._itemEls[this._activeIndex];
    if (nextEl) {
      nextEl.classList.add("active");
      nextEl.setAttribute("aria-selected", "true");
      if (scroll) nextEl.scrollIntoView({ block: "nearest" });
    }
    this._syncActiveDescendant();
  }

  _syncActiveDescendant() {
    const activeEl = this._itemEls[this._activeIndex];
    if (activeEl) this._els.input.setAttribute("aria-activedescendant", activeEl.id);
    else this._els.input.removeAttribute("aria-activedescendant");
  }

  _executeActive() {
    this._filtered[this._activeIndex]?.run?.();
  }

  _onGlobalKeydown(event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      if (this._isOpen) this.close({ restoreFocus: true });
      else this.open();
      return;
    }
    if (event.key === "Escape" && this._isOpen) {
      event.preventDefault();
      this.close({ restoreFocus: true });
    }
  }

  _onDialogKeydown(event) {
    if (!this._isOpen) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      this._setActiveIndex(this._activeIndex + 1, { scroll: true });
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      this._setActiveIndex(this._activeIndex - 1, { scroll: true });
    } else if (event.key === "Enter") {
      event.preventDefault();
      this._executeActive();
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      this.close({ restoreFocus: true });
    } else if (event.key === "Tab") {
      this._trapFocus(event);
    }
  }

  _trapFocus(event) {
    const focusables = Array.from(
      this._els.dialog.querySelectorAll(
        'input:not([disabled]), button:not([disabled]):not([hidden]):not([tabindex="-1"]), [tabindex]:not([tabindex="-1"])',
      ),
    );
    if (focusables.length === 0) {
      event.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = this.shadowRoot.activeElement;
    if (event.shiftKey && (active === first || !focusables.includes(active))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !focusables.includes(active))) {
      event.preventDefault();
      first.focus();
    }
  }

  _onInput() {
    this._query = this._els.input.value;
    this._els.clearBtn.hidden = this._query.length === 0;
    this._activeIndex = 0;
    this._renderList();
  }

  _onOverlayClick(event) {
    if (event.target === this._els.overlay) this.close({ restoreFocus: true });
  }

  _onListClick(event) {
    const row = event.target.closest(".item[data-index]");
    if (!row) return;
    if (row.tagName === "A") {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
      this.close({ restoreFocus: false });
      return;
    }
    const index = Number(row.dataset.index);
    if (!Number.isInteger(index)) return;
    this._setActiveIndex(index, { scroll: false });
    this._executeActive();
  }

  _onListPointerMove(event) {
    if (event.clientX === this._lastPointer.x && event.clientY === this._lastPointer.y) return;
    this._lastPointer.x = event.clientX;
    this._lastPointer.y = event.clientY;
    const index = Number(event.target.closest(".item[data-index]")?.dataset.index);
    if (Number.isInteger(index)) this._setActiveIndex(index, { scroll: false });
  }

  _rerenderIfOpen() {
    if (this._isOpen) this._renderList();
  }
}

if (!customElements.get("twenty-switcher")) {
  customElements.define("twenty-switcher", TwentySwitcher);
}

export { TwentySwitcher };
