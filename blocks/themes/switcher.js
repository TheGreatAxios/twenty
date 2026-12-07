/**
 * twenty.sh Studio Kit: <twenty-theme>
 * Dynamic W3C DTCG theme switcher with a measured sliding thumb.
 * Zero hardcoded themes: loads from `sources` URLs and/or `app-source="slug:collection"`
 * into themeRegistry and renders whatever themes are registered.
 */

import { themeRegistry } from "./dtcg.js";
import { SHARED_BASE_CSS, rovingKeyIndex } from "../shared/dom.js";

const STYLES = `
  ${SHARED_BASE_CSS}

  :host {
    display: inline-flex;
    vertical-align: middle;
    font-family: var(--sans);
  }

  :host([hidden]) {
    display: none;
  }

  .track {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 3px;
    border-radius: var(--r-pill, 999px);
    background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line);
    user-select: none;
    -webkit-user-select: none;
    transition:
      border-radius var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-color var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      background-color var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }

  .track:empty {
    display: none;
  }

  .thumb {
    position: absolute;
    top: 3px;
    bottom: 3px;
    left: 0;
    width: 0;
    border-radius: var(--r-pill, 999px);
    background: var(--surface);
    border: var(--border-w, 1px) solid var(--line-strong);
    box-shadow: var(--shadow-sm), var(--bevel);
    pointer-events: none;
    opacity: 0;
    transform: translateX(0);
    will-change: transform, width;
  }

  .thumb.ready {
    opacity: 1;
    transition:
      transform var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      width var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-radius var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      background-color var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-color var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      box-shadow var(--med, 240ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }

  .btn {
    position: relative;
    z-index: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    margin: 0;
    padding: 5px 11px;
    border: 0;
    border-radius: var(--r-pill, 999px);
    background: transparent;
    color: var(--muted);
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 500;
    line-height: 1;
    letter-spacing: -0.005em;
    white-space: nowrap;
    cursor: pointer;
    transition: color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }

  .btn:hover {
    color: var(--ink-2);
  }

  .btn.on {
    color: var(--ink);
  }
`;

class TwentyTheme extends HTMLElement {
  static get observedAttributes() {
    return ["sources", "app-source"];
  }

  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._mounted = false;
    this._thumbReady = false;
    this._buttons = new Map();
    this._renderedIds = "";
    this._loadedSourcesKey = "";
    this._loadedAppSource = "";
    this._trackEl = null;
    this._thumbEl = null;
    this._unsubRegistry = null;
    this._resizeObserver = null;
    this._rafId = 0;

    this._onTrackClick = this._onTrackClick.bind(this);
    this._onTrackKeydown = this._onTrackKeydown.bind(this);
    this._handleRegistryChange = this._handleRegistryChange.bind(this);
  }

  connectedCallback() {
    if (!this._mounted) {
      this._buildShell();
      this._mounted = true;
    }

    this._unsubRegistry = themeRegistry.subscribe(this._handleRegistryChange);
    this._syncFromRegistry(false);
    this._loadConfiguredSources();

    if (typeof ResizeObserver !== "undefined" && this._trackEl) {
      this._resizeObserver = new ResizeObserver(() => this._scheduleThumbMeasure(false));
      this._resizeObserver.observe(this._trackEl);
    }

    if (document.fonts && typeof document.fonts.ready?.then === "function") {
      document.fonts.ready.then(() => {
        if (this.isConnected) this._scheduleThumbMeasure(false);
      });
    }
  }

  disconnectedCallback() {
    if (this._unsubRegistry) {
      this._unsubRegistry();
      this._unsubRegistry = null;
    }
    if (this._resizeObserver) {
      this._resizeObserver.disconnect();
      this._resizeObserver = null;
    }
    if (this._rafId) {
      cancelAnimationFrame(this._rafId);
      this._rafId = 0;
    }
  }

  attributeChangedCallback(name, oldValue, newValue) {
    if (!this.isConnected || oldValue === newValue) return;
    if (name === "sources" || name === "app-source") {
      this._loadConfiguredSources();
    }
  }

  _buildShell() {
    const style = document.createElement("style");
    style.textContent = STYLES;

    const track = document.createElement("div");
    track.className = "track";
    track.setAttribute("role", "radiogroup");
    track.setAttribute("aria-label", "Theme");

    const thumb = document.createElement("span");
    thumb.className = "thumb";
    thumb.setAttribute("aria-hidden", "true");
    track.appendChild(thumb);

    track.addEventListener("click", this._onTrackClick);
    track.addEventListener("keydown", this._onTrackKeydown);

    this._trackEl = track;
    this._thumbEl = thumb;
    this.shadowRoot.append(style, track);
  }

  async _loadConfiguredSources() {
    const sourcesAttr = (this.getAttribute("sources") || "").trim();
    if (sourcesAttr && sourcesAttr !== this._loadedSourcesKey) {
      this._loadedSourcesKey = sourcesAttr;
      const urls = sourcesAttr
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean);
      for (const url of urls) {
        try {
          await themeRegistry.loadUrl(url);
        } catch {
          // Expected: individual remote or local token sources may be unreachable.
        }
      }
    }

    const appSourceAttr = (this.getAttribute("app-source") || "").trim();
    if (appSourceAttr && appSourceAttr !== this._loadedAppSource) {
      this._loadedAppSource = appSourceAttr;
      const [slug, collection] = appSourceAttr.split(":").map((part) => part.trim());
      if (slug && collection) {
        try {
          await themeRegistry.loadFromApp(slug, collection);
        } catch {
          // Expected: linked app collection may be unavailable in standalone previews.
        }
      }
    }
  }

  _handleRegistryChange() {
    this._syncFromRegistry(true);
  }

  _syncFromRegistry(animate) {
    const themes = themeRegistry.list();
    const signature = themes.map((t) => `${t.id}:${t.shortName}`).join("|");

    if (signature !== this._renderedIds) {
      this._renderButtons(themes);
      this._renderedIds = signature;
      this._scheduleThumbMeasure(true);
    }

    const activeId = this._resolveActiveId(themes);
    this._syncActive(activeId, { animate });
  }

  _resolveActiveId(themes) {
    if (themes.length === 0) return null;
    const current = themeRegistry.current();
    if (current && this._buttons.has(current)) return current;
    return themes[0].id;
  }

  _renderButtons(themes) {
    if (!this._trackEl || !this._thumbEl) return;

    for (const btn of this._buttons.values()) {
      btn.remove();
    }
    this._buttons.clear();

    for (const item of themes) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn";
      btn.dataset.themeId = item.id;
      btn.setAttribute("role", "radio");
      btn.setAttribute("aria-checked", "false");
      btn.setAttribute("title", item.name);
      btn.tabIndex = -1;
      btn.textContent = item.shortName || item.name;

      this._trackEl.appendChild(btn);
      this._buttons.set(item.id, btn);
    }
  }

  _onTrackClick(event) {
    const btn = event.target.closest("button[data-theme-id]");
    if (!btn) return;
    const id = btn.dataset.themeId;
    if (id && id !== themeRegistry.current()) {
      themeRegistry.apply(id);
    }
  }

  _onTrackKeydown(event) {
    const ids = Array.from(this._buttons.keys());
    const idx = Math.max(0, ids.indexOf(themeRegistry.current()));
    const nextIdx = rovingKeyIndex(event.key, idx, ids.length);
    if (nextIdx === -1) return;

    event.preventDefault();
    const nextId = ids[nextIdx];
    themeRegistry.apply(nextId);
    this._buttons.get(nextId)?.focus();
  }

  _syncActive(activeId, { animate = true } = {}) {
    if (!activeId) return;
    for (const [id, btn] of this._buttons.entries()) {
      const isOn = id === activeId;
      btn.classList.toggle("on", isOn);
      btn.setAttribute("aria-checked", isOn ? "true" : "false");
      btn.tabIndex = isOn ? 0 : -1;
    }
    this._positionThumb(activeId, animate);
  }

  _scheduleThumbMeasure(enableReadyAfter) {
    if (this._rafId) cancelAnimationFrame(this._rafId);
    this._rafId = requestAnimationFrame(() => {
      this._rafId = 0;
      const activeId = this._resolveActiveId(themeRegistry.list());
      if (activeId) {
        this._positionThumb(activeId, false);
      }
      if (enableReadyAfter && !this._thumbReady && this._thumbEl && activeId) {
        requestAnimationFrame(() => {
          if (!this._thumbEl) return;
          this._thumbReady = true;
          this._thumbEl.classList.add("ready");
        });
      }
    });
  }

  _positionThumb(themeId, animate) {
    const btn = this._buttons.get(themeId);
    const thumb = this._thumbEl;
    if (!btn || !thumb) return;

    const left = btn.offsetLeft;
    const width = btn.offsetWidth;
    if (width <= 0) return;

    if (!animate && this._thumbReady) {
      thumb.classList.remove("ready");
      thumb.style.width = `${width}px`;
      thumb.style.transform = `translateX(${left}px)`;
      // Force layout flush so removing/re-adding .ready does not animate resize snaps.
      void thumb.offsetWidth;
      thumb.classList.add("ready");
      return;
    }

    thumb.style.width = `${width}px`;
    thumb.style.transform = `translateX(${left}px)`;
  }
}

if (!customElements.get("twenty-theme")) {
  customElements.define("twenty-theme", TwentyTheme);
}

export { TwentyTheme };
