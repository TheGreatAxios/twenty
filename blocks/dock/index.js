/**
 * twenty.sh Studio Kit: <twenty-dock>
 * Floating bottom-right <twenty-chat compact> dock (Cmd+. / Ctrl+.).
 * Adapts to active W3C DTCG theme tokens with zero dependencies.
 */

import { icons } from "../icons/index.js";
import { SHARED_BASE_CSS, escapeHtml, readStorage, writeStorage } from "../shared/dom.js";

const DEFAULT_ROOM = "craft";
const DOCK_VISIBLE_KEY = "twenty:dock-visible";

const STYLES = `
  ${SHARED_BASE_CSS}

  :host {
    position: fixed; right: 20px; bottom: 20px; z-index: 60;
    display: flex; flex-direction: column; align-items: flex-end;
    font-family: var(--sans); color: var(--ink); -webkit-font-smoothing: antialiased;
  }
  :host([hidden]) { display: none !important; }

  .launcher {
    display: inline-flex; align-items: center; gap: 8px; margin: 0; padding: 8px 11px 8px 13px;
    border-radius: var(--r-pill, 999px); background: var(--surface);
    border: var(--border-w, 1px) solid var(--line-strong); box-shadow: var(--shadow-lg), var(--bevel);
    color: var(--ink); font: 500 13px/1 var(--sans); letter-spacing: -0.005em;
    cursor: pointer; user-select: none; -webkit-user-select: none;
    transition: background-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      border-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      transform var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .launcher:hover { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); transform: translateY(-1px); }
  .launcher:hover .launcher-icon { color: var(--accent-ink); }
  .launcher:hover .kbd {
    background: color-mix(in srgb, var(--accent-ink) 16%, transparent);
    border-color: color-mix(in srgb, var(--accent-ink) 28%, transparent);
    color: var(--accent-ink);
  }
  .launcher:active { transform: translateY(0); }
  .launcher-icon { display: inline-flex; color: var(--ink-2); }

  .kbd {
    display: inline-flex; align-items: center; gap: 2px; padding: 2px 6px;
    border-radius: var(--r-pill, 999px); background: var(--surface-2);
    border: var(--border-w, 1px) solid var(--line); color: var(--muted);
    font: 500 10.5px/1.2 var(--mono);
  }
  .kbd svg { display: block; flex-shrink: 0; }

  .panel {
    width: 380px; max-width: calc(100vw - 32px); height: 500px; max-height: calc(100vh - 40px);
    display: flex; flex-direction: column; overflow: hidden; border-radius: var(--r-lg, 14px);
    background: var(--surface); border: var(--border-w, 1px) solid var(--line-strong);
    box-shadow: var(--shadow-lg), var(--bevel); transform-origin: bottom right;
  }
  .panel-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 9px 10px 9px 12px; border-bottom: var(--border-w, 1px) solid var(--line);
    background: var(--surface); flex-shrink: 0;
  }
  .room-title {
    display: inline-flex; align-items: center; gap: 5px; min-width: 0;
    font-size: 13px; font-weight: 600; letter-spacing: -0.01em; color: var(--ink);
  }
  .room-hash { font-family: var(--mono); font-weight: 500; color: var(--muted); }
  .head-right { display: inline-flex; align-items: center; gap: 6px; }

  .close-btn {
    display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px;
    padding: 0; border: 0; border-radius: var(--r-sm, 6px); background: transparent;
    color: var(--muted); cursor: pointer;
    transition: background-color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1)),
      color var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
  }
  .close-btn:hover { background: var(--surface-2); color: var(--ink); }

  .chat-host { flex: 1; min-height: 0; display: flex; flex-direction: column; }
  .chat-host twenty-chat { flex: 1; min-height: 0; height: 100%; border: 0; border-radius: 0; box-shadow: none; }

  @media (max-width: 480px) {
    :host { right: 16px; bottom: 16px; }
    .panel {
      position: fixed; left: 16px; right: 16px; bottom: 16px;
      width: auto; max-width: none; height: min(500px, calc(100vh - 32px)); max-height: calc(100vh - 32px);
    }
  }
`;

export class TwentyDock extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._mounted = false;
    this._chatEl = null;
    this._els = {};
    this._state = {
      display: readStorage(DOCK_VISIBLE_KEY) === "false" ? "hidden" : "collapsed",
    };
    this._onGlobalKeydown = this._onGlobalKeydown.bind(this);
  }

  get room() {
    return this.getAttribute("room") || DEFAULT_ROOM;
  }

  get isOpen() {
    return this._state.display === "open";
  }

  get isVisible() {
    return this._state.display !== "hidden";
  }

  connectedCallback() {
    if (!this._mounted) {
      this._buildShell();
      this._mounted = true;
    }
    this._renderState();
    window.addEventListener("keydown", this._onGlobalKeydown);
  }

  disconnectedCallback() {
    window.removeEventListener("keydown", this._onGlobalKeydown);
  }

  open() {
    this._transition("open");
    requestAnimationFrame(() => this._chatEl?.focusComposer?.());
  }

  close() {
    if (this._state.display !== "open") return;
    this._transition("collapsed");
    this._els.launcher?.focus();
  }

  toggle() {
    if (this._state.display === "open") this.close();
    else this.open();
  }

  setVisible(visible) {
    if (visible) {
      if (this._state.display === "hidden") this._transition("collapsed");
    } else if (this._state.display !== "hidden") {
      this._transition("hidden");
    }
  }

  _transition(nextDisplay) {
    if (this._state.display === nextDisplay) return;
    this._state = { display: nextDisplay };
    writeStorage(DOCK_VISIBLE_KEY, nextDisplay === "hidden" ? "false" : "true");
    this._renderState();
    this.dispatchEvent(
      new CustomEvent("twenty:dock-change", {
        bubbles: true,
        composed: true,
        detail: {
          display: nextDisplay,
          open: nextDisplay === "open",
          visible: nextDisplay !== "hidden",
        },
      }),
    );
  }

  _renderState() {
    const { display } = this._state;
    const isOpen = display === "open";
    this.hidden = display === "hidden";
    this._els.launcher.hidden = isOpen;
    this._els.launcher.setAttribute("aria-expanded", isOpen ? "true" : "false");
    this._els.panel.hidden = !isOpen;
    if (isOpen && !this._chatEl) this._mountChat();
  }

  _mountChat() {
    const chat = document.createElement("twenty-chat");
    chat.setAttribute("room", this.room);
    chat.setAttribute("compact", "");
    for (const tag of [
      "twenty-mention-provider",
      "twenty-page-provider",
      "twenty-command-provider",
    ]) {
      const prov = document.createElement(tag);
      prov.setAttribute("slot", "providers");
      chat.appendChild(prov);
    }
    this._els.chatHost.replaceChildren(chat);
    this._chatEl = chat;
  }

  _buildShell() {
    const room = escapeHtml(this.room);
    this.shadowRoot.innerHTML = `
      <style>${STYLES}</style>
      <button type="button" class="launcher" aria-expanded="false" aria-label="Open chat">
        <span class="launcher-icon" aria-hidden="true">${icons.send(13)}</span>
        <span>Chat</span>
        <span class="kbd" aria-hidden="true">${icons.command(11)}<span>.</span></span>
      </button>
      <section class="panel" hidden aria-label="${room} chat">
        <div class="panel-head">
          <div class="room-title"><span class="room-hash">#</span><span>${room}</span></div>
          <div class="head-right">
            <span class="kbd" aria-hidden="true">${icons.command(10)}<span>.</span></span>
            <button type="button" class="close-btn" aria-label="Close chat" title="Close (Esc or ⌘.)">${icons.x(14)}</button>
          </div>
        </div>
        <div class="chat-host"></div>
      </section>
    `;

    const r = this.shadowRoot;
    this._els = {
      launcher: r.querySelector(".launcher"),
      panel: r.querySelector(".panel"),
      chatHost: r.querySelector(".chat-host"),
    };
    this._els.launcher.addEventListener("click", () => this.open());
    r.querySelector(".close-btn").addEventListener("click", () => this.close());
  }

  _onGlobalKeydown(event) {
    if ((event.metaKey || event.ctrlKey) && event.key === ".") {
      event.preventDefault();
      this.toggle();
      return;
    }
    if (event.key === "Escape" && this._state.display === "open") {
      if (event.defaultPrevented) return;
      event.preventDefault();
      this.close();
    }
  }
}

if (typeof customElements !== "undefined" && !customElements.get("twenty-dock")) {
  customElements.define("twenty-dock", TwentyDock);
}

export default TwentyDock;
