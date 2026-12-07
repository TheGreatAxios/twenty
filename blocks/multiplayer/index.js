/**
 * twenty.sh Studio Kit: <twenty-presence room="studio">
 * Overlapping avatar stack with hover fan-out, detail card, and an inline
 * self-profile popover that persists across presence heartbeats.
 */

import { icons } from "../icons/index.js";
import {
  AVATAR_PALETTE,
  SHARED_BASE_CSS,
  clampFixedPosition,
  escapeHtml,
  formatRelativeTime,
  initials,
  sanitizeColor,
} from "../shared/dom.js";
import { store } from "./sync.js";

const HOVER_HIDE_DELAY_MS = 110;
const HOVER_SHOW_DELAY_MS = 120;
const MAX_VISIBLE_AVATARS = 4;
const STATUS_PRESETS = Object.freeze(["In studio", "Deep work", "Reviewing", "Heads down"]);

const STYLES = `
  ${SHARED_BASE_CSS}

  :host {
    --ease-fast: var(--fast, 140ms) var(--ease, cubic-bezier(0.16, 1, 0.3, 1));
    display: inline-flex;
    align-items: center;
    vertical-align: middle;
    font-family: var(--sans);
  }

  .wrap, .stack { display: inline-flex; align-items: center; }
  .wrap { position: relative; }
  .stack { gap: 5px; padding: 2px 0; }

  .avatar, .overflow-pill {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 28px;
    border: 0;
    border-radius: var(--r-pill, 999px);
    font-family: var(--sans);
    font-weight: 600;
    line-height: 1;
    cursor: default;
    transition: transform var(--ease-fast), box-shadow var(--ease-fast);
  }

  .avatar {
    --av-color: var(--accent);
    width: 28px;
    padding: 0;
    background: var(--surface-2);
    background: color-mix(in srgb, var(--av-color) 16%, var(--surface));
    color: var(--av-color);
    color: color-mix(in srgb, var(--av-color) 86%, var(--ink));
    font-size: 10.5px;
    letter-spacing: 0.02em;
    user-select: none;
    -webkit-user-select: none;
    box-shadow: 0 0 0 2px var(--surface), inset 0 0 0 1.25px color-mix(in srgb, var(--av-color) 42%, transparent);
  }

  .avatar[data-me="true"] {
    cursor: pointer;
    box-shadow:
      0 0 0 2px var(--surface),
      0 0 0 3.25px color-mix(in srgb, var(--av-color) 44%, transparent),
      inset 0 0 0 1.25px color-mix(in srgb, var(--av-color) 52%, transparent);
  }

  .avatar:hover { transform: translateY(-1.5px) scale(1.05); z-index: 3; }
  .avatar:focus-visible { outline-offset: 3px; z-index: 4; }
  .initials { pointer-events: none; }

  .status-dot {
    position: absolute;
    right: -2px;
    bottom: -2px;
    width: 7px;
    height: 7px;
    border-radius: var(--r-pill, 999px);
    border: 1.5px solid var(--surface);
    background: var(--ok);
    pointer-events: none;
  }

  .status-dot[data-state="online"] { animation: pulse-online 2.6s ease-in-out infinite; }
  .status-dot[data-state="idle"] { background: var(--warn); }
  .status-dot[data-state="typing"] {
    right: -3px;
    width: auto;
    height: 10px;
    padding: 0 2.5px;
    background: var(--surface);
    border: var(--border-w, 1px) solid var(--line-strong);
    box-shadow: var(--shadow-sm);
    display: inline-flex;
    align-items: center;
    gap: 1.5px;
  }

  .typing-pip {
    width: 2.5px;
    height: 2.5px;
    border-radius: 50%;
    background: var(--accent);
    animation: typing-bounce 1.1s ease-in-out infinite;
  }
  .typing-pip:nth-child(2) { animation-delay: 0.16s; }
  .typing-pip:nth-child(3) { animation-delay: 0.32s; }

  @keyframes pulse-online {
    0%, 100% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--ok) 45%, transparent); }
    50% { box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 0%, transparent); }
  }

  @keyframes typing-bounce {
    0%, 80%, 100% { opacity: 0.35; transform: translateY(0); }
    40% { opacity: 1; transform: translateY(-1.5px); }
  }

  .overflow-pill {
    min-width: 28px;
    padding: 0 7px;
    background: var(--surface-2);
    color: var(--muted);
    font-size: 11px;
    font-variant-numeric: tabular-nums;
    box-shadow: 0 0 0 2px var(--surface), inset 0 0 0 1px var(--line-strong);
  }

  /* Floating layers (hover card + self-profile popover) */
  .hover-card, .popover {
    position: fixed;
    top: 0;
    left: 0;
    border-radius: var(--r-lg, 14px);
    border: var(--border-w, 1px) solid var(--line-strong);
    color: var(--ink);
    opacity: 0;
    visibility: hidden;
    pointer-events: none;
    transform: translateY(4px) scale(0.985);
    transition: opacity var(--ease-fast), transform var(--ease-fast), visibility 0s linear var(--fast, 140ms);
  }

  .hover-card {
    z-index: 8800;
    width: 248px;
    padding: 12px;
    background: var(--surface);
    background: color-mix(in srgb, var(--surface) 94%, transparent);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    box-shadow: var(--shadow-md), var(--bevel);
  }

  .popover {
    z-index: 8900;
    width: 284px;
    padding: 14px;
    background: var(--surface);
    box-shadow: var(--shadow-lg), var(--bevel);
  }

  .hover-card[data-open="true"], .popover[data-open="true"] {
    opacity: 1;
    visibility: visible;
    pointer-events: auto;
    transform: translateY(0) scale(1);
    transition: opacity var(--ease-fast), transform var(--ease-fast), visibility 0s linear 0s;
  }

  .card-head, .card-name-row, .activity-row, .swatches { display: flex; align-items: center; }
  .card-head { gap: 10px; }
  .card-name-row { gap: 6px; }
  .card-ident { min-width: 0; flex: 1; }
  .card-name, .card-role, .overflow-sub { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  .card-badge {
    --av-color: var(--accent);
    width: 32px;
    height: 32px;
    border-radius: var(--r-pill, 999px);
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: color-mix(in srgb, var(--av-color) 16%, var(--surface));
    color: color-mix(in srgb, var(--av-color) 86%, var(--ink));
    box-shadow: inset 0 0 0 1.25px color-mix(in srgb, var(--av-color) 46%, transparent);
    font-size: 11.5px;
    font-weight: 600;
  }

  .card-name { font-size: 13px; font-weight: 600; line-height: 1.25; color: var(--ink); }
  .card-role { font-size: 11.5px; line-height: 1.3; color: var(--muted); }
  .you-tag {
    padding: 1px 5px;
    border-radius: var(--r-pill, 999px);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 10px;
    font-weight: 600;
    line-height: 1.35;
    flex-shrink: 0;
  }

  .card-meta {
    margin-top: 10px;
    padding-top: 9px;
    border-top: var(--border-w, 1px) solid var(--line);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .activity-row { gap: 7px; font-size: 12px; line-height: 1.35; color: var(--ink-2); }
  .activity-dot { width: 7px; height: 7px; border-radius: var(--r-pill, 999px); flex-shrink: 0; background: var(--ok); }
  .activity-dot[data-state="idle"] { background: var(--warn); }
  .activity-dot[data-state="typing"] { background: var(--accent); }
  .status-note { font-size: 11.5px; line-height: 1.35; color: var(--muted); padding-left: 14px; }

  .card-foot, .overflow-row, .pop-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .card-foot { margin-top: 8px; font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .card-edit-hint { color: var(--accent); font-weight: 500; }

  .overflow-list { display: flex; flex-direction: column; gap: 8px; }
  .overflow-title { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .overflow-row { font-size: 12px; color: var(--ink); }
  .overflow-sub { font-size: 11px; color: var(--muted); max-width: 110px; }

  /* Self-profile popover controls */
  .pop-head { margin-bottom: 12px; }
  .pop-title { font-size: 13px; font-weight: 600; color: var(--ink); }
  .pop-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    padding: 0;
    border: 0;
    border-radius: var(--r-sm, 6px);
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    transition: background-color var(--ease-fast), color var(--ease-fast);
  }
  .pop-close:hover { background: var(--surface-2); color: var(--ink); }

  .field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 11px; }
  .field-label { font-size: 11px; font-weight: 600; color: var(--muted); letter-spacing: 0.01em; }

  .text-input {
    width: 100%;
    padding: 7px 10px;
    border-radius: var(--r-sm, 6px);
    border: var(--border-w, 1px) solid var(--line-strong);
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.3;
    caret-color: var(--accent);
    transition: border-color var(--ease-fast), box-shadow var(--ease-fast);
  }
  .text-input:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--ring); }

  .presets { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 6px; }
  .preset-btn {
    padding: 4px 8px;
    border-radius: var(--r-pill, 999px);
    border: var(--border-w, 1px) solid var(--line);
    background: var(--surface-2);
    color: var(--ink-2);
    font-family: var(--sans);
    font-size: 11.5px;
    font-weight: 500;
    line-height: 1.2;
    cursor: pointer;
    transition: background-color var(--ease-fast), border-color var(--ease-fast), color var(--ease-fast);
  }
  .preset-btn:hover { background: var(--surface-hover); color: var(--ink); }
  .preset-btn.active {
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 40%, transparent);
    color: var(--accent);
  }

  .swatches { gap: 8px; }
  .swatch-btn {
    width: 24px;
    height: 24px;
    padding: 0;
    border-radius: var(--r-pill, 999px);
    border: 2px solid transparent;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: #fff;
    cursor: pointer;
    box-shadow: inset 0 0 0 1px rgba(0, 0, 0, 0.14);
    transition: transform var(--ease-fast), box-shadow var(--ease-fast);
  }
  .swatch-btn:hover { transform: scale(1.08); }
  .swatch-btn.selected { box-shadow: 0 0 0 2px var(--surface), 0 0 0 3.5px var(--ink); }

  .pop-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 14px;
    padding-top: 11px;
    border-top: var(--border-w, 1px) solid var(--line);
  }

  .btn-secondary, .btn-primary {
    padding: 6px 12px;
    border-radius: var(--r-sm, 6px);
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 500;
    line-height: 1.2;
    cursor: pointer;
    transition: background-color var(--ease-fast), opacity var(--ease-fast);
  }
  .btn-secondary { border: var(--border-w, 1px) solid var(--line-strong); background: transparent; color: var(--ink-2); }
  .btn-secondary:hover { background: var(--surface-2); color: var(--ink); }
  .btn-primary { border: var(--border-w, 1px) solid transparent; background: var(--accent); color: var(--accent-ink); }
  .btn-primary:hover { opacity: 0.92; }
`;

class TwentyPresence extends HTMLElement {
  static observedAttributes = ["room"];

  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._mounted = false;
    this._people = [];
    this._avatarNodes = new Map();
    this._overflowEl = null;
    this._stackEl = null;
    this._hoverCardEl = null;
    this._popoverEl = null;

    // Discriminated layer state:
    // { kind: "closed" }
    // | { kind: "hover-pending", targetId, anchorEl, timer }
    // | { kind: "hover-open", targetId, anchorEl, hideTimer }
    // | { kind: "profile-open", anchorEl }
    this._layer = { kind: "closed" };

    this._selectedColor = AVATAR_PALETTE[0];
    this._nameInput = null;
    this._statusInput = null;
    this._presetBtns = [];
    this._swatchBtns = [];
    this._unsubPresence = null;
    this._unsubMe = null;

    this._onPresenceUpdate = this._onPresenceUpdate.bind(this);
    this._onWindowPointerDown = this._onWindowPointerDown.bind(this);
    this._onWindowKeydown = this._onWindowKeydown.bind(this);
    this._onViewportShift = this._onViewportShift.bind(this);
  }

  get room() {
    return this.getAttribute("room") || "studio";
  }

  attributeChangedCallback(name, oldValue, newValue) {
    if (name === "room" && oldValue !== newValue && this._mounted) {
      this._syncStack();
    }
  }

  connectedCallback() {
    if (!this._mounted) {
      this._buildShell();
      this._mounted = true;
    }

    this._syncStack();
    this._unsubPresence = store.subscribe("presence", this._onPresenceUpdate);
    this._unsubMe = store.subscribe("me", this._onPresenceUpdate);

    window.addEventListener("pointerdown", this._onWindowPointerDown, true);
    window.addEventListener("keydown", this._onWindowKeydown);
    window.addEventListener("resize", this._onViewportShift, { passive: true });
    window.addEventListener("scroll", this._onViewportShift, { passive: true, capture: true });
  }

  disconnectedCallback() {
    this._unsubPresence?.();
    this._unsubPresence = null;
    this._unsubMe?.();
    this._unsubMe = null;
    this._setLayer({ kind: "closed" });
    window.removeEventListener("pointerdown", this._onWindowPointerDown, true);
    window.removeEventListener("keydown", this._onWindowKeydown);
    window.removeEventListener("resize", this._onViewportShift);
    window.removeEventListener("scroll", this._onViewportShift, { capture: true });
  }

  _setLayer(next) {
    const prev = this._layer;
    if (prev.kind === "hover-pending" && prev.timer) clearTimeout(prev.timer);
    if (prev.kind === "hover-open" && prev.hideTimer) clearTimeout(prev.hideTimer);

    this._layer = next;

    if (this._hoverCardEl) {
      this._hoverCardEl.dataset.open = next.kind === "hover-open" ? "true" : "false";
    }
    if (this._popoverEl) {
      this._popoverEl.dataset.open = next.kind === "profile-open" ? "true" : "false";
    }
  }

  _buildShell() {
    const style = document.createElement("style");
    style.textContent = STYLES;

    const wrap = document.createElement("div");
    wrap.className = "wrap";

    const stack = document.createElement("div");
    stack.className = "stack";
    stack.setAttribute("role", "group");
    stack.setAttribute("aria-label", `Active in #${this.room}`);

    const hoverCard = document.createElement("div");
    hoverCard.className = "hover-card";
    hoverCard.dataset.open = "false";
    hoverCard.setAttribute("role", "tooltip");
    hoverCard.addEventListener("pointerenter", () => {
      if (this._layer.kind === "hover-open" && this._layer.hideTimer) {
        this._setLayer({
          kind: "hover-open",
          targetId: this._layer.targetId,
          anchorEl: this._layer.anchorEl,
          hideTimer: 0,
        });
      }
    });
    hoverCard.addEventListener("pointerleave", () => this._scheduleHoverHide());

    const popover = this._buildPopover();
    wrap.append(stack, hoverCard, popover);

    this._stackEl = stack;
    this._hoverCardEl = hoverCard;
    this._popoverEl = popover;
    this.shadowRoot.append(style, wrap);
  }

  _buildPopover() {
    const popover = document.createElement("div");
    popover.className = "popover";
    popover.dataset.open = "false";
    popover.setAttribute("role", "dialog");
    popover.setAttribute("aria-label", "Edit your studio profile");

    const presetsMarkup = STATUS_PRESETS.map(
      (preset) =>
        `<button type="button" class="preset-btn" data-preset="${escapeHtml(preset)}">${escapeHtml(preset)}</button>`,
    ).join("");

    const swatchesMarkup = AVATAR_PALETTE.map(
      (hex) =>
        `<button type="button" class="swatch-btn" style="background: ${hex}" data-color="${hex}" role="radio" aria-checked="false" aria-label="Select color ${hex}"></button>`,
    ).join("");

    popover.innerHTML = `
      <div class="pop-head">
        <span class="pop-title">Your studio profile</span>
        <button type="button" class="pop-close" aria-label="Close profile editor">${icons.x(13)}</button>
      </div>
      <form>
        <div class="field">
          <label class="field-label" for="presence-name-input">Display name</label>
          <input id="presence-name-input" name="display-name" type="text" class="text-input" maxlength="48" placeholder="Your name" autocomplete="off" />
        </div>
        <div class="field">
          <label class="field-label" for="presence-status-input">Status</label>
          <div class="presets">${presetsMarkup}</div>
          <input id="presence-status-input" name="status" type="text" class="text-input" maxlength="64" placeholder="What are you working on?" autocomplete="off" />
        </div>
        <div class="field">
          <span class="field-label">Ring color</span>
          <div class="swatches" role="radiogroup" aria-label="Avatar ring color">${swatchesMarkup}</div>
        </div>
        <div class="pop-actions">
          <button type="button" class="btn-secondary">Cancel</button>
          <button type="submit" class="btn-primary">Save</button>
        </div>
      </form>
    `;

    this._nameInput = popover.querySelector("#presence-name-input");
    this._statusInput = popover.querySelector("#presence-status-input");
    this._presetBtns = Array.from(popover.querySelectorAll(".preset-btn"));
    this._swatchBtns = Array.from(popover.querySelectorAll(".swatch-btn"));

    popover.querySelector(".pop-close").addEventListener("click", () => this._closePopover(true));
    popover.querySelector(".btn-secondary").addEventListener("click", () => this._closePopover(true));
    popover.querySelector("form").addEventListener("submit", (event) => {
      event.preventDefault();
      this._saveProfile();
    });
    this._statusInput.addEventListener("input", () => {
      this._syncPresetHighlight(this._statusInput.value.trim());
    });

    for (const btn of this._presetBtns) {
      btn.addEventListener("click", () => {
        this._nameInput.blur();
        this._statusInput.value = btn.dataset.preset || "";
        this._syncPresetHighlight(this._statusInput.value);
      });
    }

    for (const btn of this._swatchBtns) {
      btn.addEventListener("click", () => this._selectSwatch(btn.dataset.color));
    }

    return popover;
  }

  _onPresenceUpdate() {
    // Targeted update: never touches or resets an open self-profile popover.
    this._syncStack();
    if (this._layer.kind === "hover-open" && !this._renderHoverCardContent(this._layer.targetId)) {
      this._setLayer({ kind: "closed" });
    }
  }

  _syncStack() {
    if (!this._stackEl) return;
    const people = store.getPresence(this.room);
    this._people = people;
    this._stackEl.setAttribute("aria-label", `Active in #${this.room}`);

    const visible = people.slice(0, MAX_VISIBLE_AVATARS);
    const overflow = people.slice(MAX_VISIBLE_AVATARS);
    const visibleIds = new Set(visible.map((p) => p.id));

    for (const [id, el] of this._avatarNodes.entries()) {
      if (!visibleIds.has(id)) {
        el.remove();
        this._avatarNodes.delete(id);
      }
    }

    visible.forEach((person, idx) => {
      let btn = this._avatarNodes.get(person.id);
      if (!btn) {
        btn = this._createAvatarNode(person.id);
        this._avatarNodes.set(person.id, btn);
      }
      this._updateAvatarNode(btn, person);

      const currentAtIdx = this._stackEl.children[idx];
      if (currentAtIdx !== btn) {
        this._stackEl.insertBefore(btn, currentAtIdx || null);
      }
    });

    if (overflow.length > 0) {
      if (!this._overflowEl) {
        const pill = document.createElement("button");
        pill.type = "button";
        pill.className = "overflow-pill";
        pill.addEventListener("pointerenter", () => this._scheduleHoverShow("__overflow__", pill));
        pill.addEventListener("pointerleave", () => this._scheduleHoverHide());
        pill.addEventListener("focus", () => this._openHover("__overflow__", pill));
        pill.addEventListener("blur", () => this._scheduleHoverHide());
        this._overflowEl = pill;
      }
      this._overflowEl.textContent = `+${overflow.length}`;
      this._overflowEl.setAttribute("aria-label", `${overflow.length} more active members`);
      if (this._overflowEl.parentNode !== this._stackEl) {
        this._stackEl.appendChild(this._overflowEl);
      }
    } else if (this._overflowEl) {
      this._overflowEl.remove();
    }
  }

  _createAvatarNode(personId) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "avatar";
    btn.dataset.personId = personId;
    btn.innerHTML = '<span class="initials"></span><span class="status-dot" aria-hidden="true"></span>';

    btn.addEventListener("pointerenter", () => this._scheduleHoverShow(personId, btn));
    btn.addEventListener("pointerleave", () => this._scheduleHoverHide());
    btn.addEventListener("focus", () => this._openHover(personId, btn));
    btn.addEventListener("blur", () => this._scheduleHoverHide());
    btn.addEventListener("click", () => {
      const person = this._people.find((p) => p.id === personId);
      if (!person?.isMe) return;
      if (this._layer.kind === "profile-open") {
        this._closePopover(false);
      } else {
        this._openPopover(btn);
      }
    });

    return btn;
  }

  _updateAvatarNode(btn, person) {
    btn.style.setProperty("--av-color", sanitizeColor(person.color, person.id));
    btn.dataset.me = person.isMe ? "true" : "false";
    btn.setAttribute(
      "aria-label",
      person.isMe
        ? `${person.name} (You) — ${person.activity}. Click to edit profile.`
        : `${person.name} — ${person.activity}`,
    );

    const initSpan = btn.querySelector(".initials");
    const nextInitials = initials(person.name);
    if (initSpan && initSpan.textContent !== nextInitials) {
      initSpan.textContent = nextInitials;
    }

    const dot = btn.querySelector(".status-dot");
    const nextState = person.state || "online";
    if (dot && dot.dataset.state !== nextState) {
      dot.dataset.state = nextState;
      dot.innerHTML =
        nextState === "typing"
          ? '<span class="typing-pip"></span><span class="typing-pip"></span><span class="typing-pip"></span>'
          : "";
    }
  }

  _scheduleHoverShow(targetId, anchorEl) {
    if (this._layer.kind === "profile-open") return;

    // Switch smoothly without re-delaying when a hover card is already visible.
    if (this._layer.kind === "hover-open") {
      this._openHover(targetId, anchorEl);
      return;
    }

    const timer = window.setTimeout(() => {
      if (this._layer.kind === "hover-pending" && this._layer.timer === timer) {
        this._openHover(targetId, anchorEl);
      }
    }, HOVER_SHOW_DELAY_MS);
    this._setLayer({ kind: "hover-pending", targetId, anchorEl, timer });
  }

  _scheduleHoverHide() {
    if (this._layer.kind === "hover-pending") {
      this._setLayer({ kind: "closed" });
      return;
    }
    if (this._layer.kind !== "hover-open") return;

    const { targetId, anchorEl } = this._layer;
    const hideTimer = window.setTimeout(() => {
      if (this._layer.kind === "hover-open" && this._layer.hideTimer === hideTimer) {
        this._setLayer({ kind: "closed" });
      }
    }, HOVER_HIDE_DELAY_MS);
    this._setLayer({ kind: "hover-open", targetId, anchorEl, hideTimer });
  }

  _openHover(targetId, anchorEl) {
    if (this._layer.kind === "profile-open" || !this._hoverCardEl || !anchorEl) return;
    if (!this._renderHoverCardContent(targetId)) {
      this._setLayer({ kind: "closed" });
      return;
    }
    this._setLayer({ kind: "hover-open", targetId, anchorEl, hideTimer: 0 });
    this._positionLayer(this._hoverCardEl, anchorEl);
  }

  _renderHoverCardContent(targetId) {
    if (!this._hoverCardEl) return false;

    if (targetId === "__overflow__") {
      const extra = this._people.slice(MAX_VISIBLE_AVATARS);
      if (extra.length === 0) return false;
      const rows = extra
        .map(
          (p) =>
            `<div class="overflow-row"><span>${escapeHtml(p.name)}</span><span class="overflow-sub">${escapeHtml(p.activity)}</span></div>`,
        )
        .join("");
      this._hoverCardEl.innerHTML = `<div class="overflow-list"><div class="overflow-title">Also in #${escapeHtml(this.room)}</div>${rows}</div>`;
      return true;
    }

    const person = this._people.find((p) => p.id === targetId);
    if (!person) return false;

    const color = sanitizeColor(person.color, person.id);
    const activity = person.activity || `In #${this.room}`;
    const statusText = (person.status || "").trim();
    const showDistinctStatus = statusText && statusText.toLowerCase() !== activity.toLowerCase();
    const activeTime = formatRelativeTime(person.lastSeen) || "Just now";

    this._hoverCardEl.innerHTML = `
      <div class="card-head">
        <span class="card-badge" style="--av-color: ${escapeHtml(color)}">${escapeHtml(initials(person.name))}</span>
        <div class="card-ident">
          <div class="card-name-row">
            <span class="card-name">${escapeHtml(person.name)}</span>
            ${person.isMe ? '<span class="you-tag">You</span>' : ""}
          </div>
          <div class="card-role">${escapeHtml(person.role || "Member")}</div>
        </div>
      </div>
      <div class="card-meta">
        <div class="activity-row">
          <span class="activity-dot" data-state="${escapeHtml(person.state || "online")}"></span>
          <span>${escapeHtml(activity)}</span>
        </div>
        ${showDistinctStatus ? `<div class="status-note">${escapeHtml(statusText)}</div>` : ""}
      </div>
      <div class="card-foot">
        <span>Active ${escapeHtml(activeTime)}</span>
        ${person.isMe ? '<span class="card-edit-hint">Click to edit</span>' : ""}
      </div>
    `;
    return true;
  }

  _openPopover(anchorEl) {
    if (!this._popoverEl) return;
    const me = store.getMe();

    if (this._nameInput) this._nameInput.value = me.name || "";
    if (this._statusInput) this._statusInput.value = me.status || "";
    this._syncPresetHighlight((me.status || "").trim());
    this._selectSwatch(sanitizeColor(me.color, me.id));

    this._setLayer({ kind: "profile-open", anchorEl });
    this._positionLayer(this._popoverEl, anchorEl);

    requestAnimationFrame(() => {
      if (this._layer.kind === "profile-open" && this._nameInput) {
        this._nameInput.focus();
        this._nameInput.select();
      }
    });
  }

  _closePopover(restoreFocus) {
    if (this._layer.kind !== "profile-open") return;
    const { anchorEl } = this._layer;
    this._setLayer({ kind: "closed" });
    if (restoreFocus && anchorEl && typeof anchorEl.focus === "function") {
      anchorEl.focus();
    }
  }

  _syncPresetHighlight(value) {
    const normalized = String(value || "").toLowerCase();
    for (const btn of this._presetBtns) {
      btn.classList.toggle("active", (btn.dataset.preset || "").toLowerCase() === normalized);
    }
  }

  _selectSwatch(hex) {
    this._selectedColor = AVATAR_PALETTE.includes(hex) ? hex : AVATAR_PALETTE[0];
    for (const btn of this._swatchBtns) {
      const isSelected = btn.dataset.color === this._selectedColor;
      btn.classList.toggle("selected", isSelected);
      btn.setAttribute("aria-checked", isSelected ? "true" : "false");
      btn.innerHTML = isSelected ? icons.check(11) : "";
    }
  }

  _saveProfile() {
    const nextName = this._nameInput ? this._nameInput.value.trim() : "";
    const nextStatus = this._statusInput ? this._statusInput.value.trim() : "";
    const patch = { status: nextStatus, color: this._selectedColor };
    if (nextName) patch.name = nextName;
    store.updateMe(patch);
    this._closePopover(true);
  }

  _positionLayer(layerEl, anchorEl) {
    if (!layerEl || !anchorEl || !anchorEl.isConnected) return;
    const anchorRect = anchorEl.getBoundingClientRect();
    const layerRect = layerEl.getBoundingClientRect();
    const { left, top } = clampFixedPosition(
      anchorRect,
      layerRect.width || 260,
      layerRect.height || 160,
      { gap: 8, margin: 12 },
    );
    layerEl.style.left = `${Math.round(left)}px`;
    layerEl.style.top = `${Math.round(top)}px`;
  }

  _onWindowPointerDown(event) {
    if (this._layer.kind !== "profile-open" || !this._popoverEl) return;
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    if (path.includes(this._popoverEl)) return;
    if (this._layer.anchorEl && path.includes(this._layer.anchorEl)) return;
    this._closePopover(false);
  }

  _onWindowKeydown(event) {
    if (event.key !== "Escape") return;
    if (this._layer.kind === "profile-open") {
      event.preventDefault();
      this._closePopover(true);
    } else if (this._layer.kind === "hover-open" || this._layer.kind === "hover-pending") {
      this._setLayer({ kind: "closed" });
    }
  }

  _onViewportShift() {
    if (this._layer.kind === "profile-open") {
      this._positionLayer(this._popoverEl, this._layer.anchorEl);
    } else if (this._layer.kind === "hover-open") {
      this._positionLayer(this._hoverCardEl, this._layer.anchorEl);
    }
  }
}

if (!customElements.get("twenty-presence")) {
  customElements.define("twenty-presence", TwentyPresence);
}

export { TwentyPresence };
