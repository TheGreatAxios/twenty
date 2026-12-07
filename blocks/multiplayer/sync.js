/**
 * twenty.sh Studio Kit: Multiplayer Identity, Presence & Cross-Tab Sync
 * Zero dependencies. Syncs across tabs via BroadcastChannel and persists via twenty.db + localStorage.
 */

import {
  avatarColor,
  makeId,
  readStorage,
  sanitizeColor,
  slugify,
  writeStorage,
} from "../shared/dom.js";

const BROADCAST_CHANNEL_NAME = "twenty:kit:sync";
const DEFAULT_PROFILE = Object.freeze({
  id: "ada",
  name: "Ada Lovelace",
  role: "Founder",
  status: "In studio",
  color: "#b85a3a",
});
const HEARTBEAT_INTERVAL_MS = 10_000;
const IDLE_AFTER_MS = 60_000;
const PRESENCE_COLLECTION = "presence-studio";
const PRESENCE_TTL_MS = 30_000;
const PROFILE_KEY = "twenty:profile";
const STATE_RANK = Object.freeze({ typing: 0, online: 1, idle: 2 });
const TYPING_TTL_MS = 3_500;

const tabId = makeId("tab");
const presenceKey = slugify(tabId).slice(0, 60) || "anon";
const listeners = new Map();
const remotePeers = new Map(); // key -> peer record
const roomActivities = new Map(); // room -> string
const typingTimers = new Map(); // room -> timeout id
const typingState = new Map(); // `${room}:${senderKey}` -> typing record
const rowFocusState = new Map(); // `${tableName}:${senderKey}` -> focus record

let me = loadLocalProfile();
let lastInteractionAt = Date.now();
let myState = "online";
let channel = null;

function deriveNameFromId(id) {
  const base = String(id || "").split("@")[0];
  const words = base
    .replace(/[._-]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (words.length === 0) return DEFAULT_PROFILE.name;
  return words.map((w) => w[0].toUpperCase() + w.slice(1)).join(" ");
}

function loadLocalProfile() {
  const raw = readStorage(PROFILE_KEY);
  if (!raw) return { ...DEFAULT_PROFILE };
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return { ...DEFAULT_PROFILE };
    const id =
      typeof parsed.id === "string" && parsed.id.trim() ? parsed.id.trim() : DEFAULT_PROFILE.id;
    const name =
      typeof parsed.name === "string" && parsed.name.trim()
        ? parsed.name.trim()
        : DEFAULT_PROFILE.name;
    const role =
      typeof parsed.role === "string" && parsed.role.trim()
        ? parsed.role.trim()
        : DEFAULT_PROFILE.role;
    const status =
      typeof parsed.status === "string" ? parsed.status.trim() : DEFAULT_PROFILE.status;
    const color = sanitizeColor(parsed.color, id);
    return { id, name, role, status, color };
  } catch {
    return { ...DEFAULT_PROFILE };
  }
}

function saveLocalProfile(profile) {
  writeStorage(PROFILE_KEY, JSON.stringify(profile));
}

function emit(event, payload) {
  const set = listeners.get(event);
  if (!set || set.size === 0) return;
  for (const fn of set) {
    try {
      fn(payload);
    } catch {
      // Expected: isolate subscriber errors so one component cannot break sync.
    }
  }
}

function initBroadcastChannel() {
  if (typeof BroadcastChannel === "undefined") return;
  try {
    channel = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
    channel.addEventListener("message", handleBroadcastMessage);
  } catch {
    channel = null;
  }
}

export function broadcast(event, payload) {
  if (channel) {
    try {
      channel.postMessage({
        event,
        payload,
        senderTabId: tabId,
        ts: Date.now(),
      });
    } catch {
      // Expected: channel may close during page unload.
    }
  }
  if (event === "chat" || event === "table") {
    emit(event, payload);
  }
}

function handleBroadcastMessage(evt) {
  const msg = evt?.data;
  if (!msg || typeof msg !== "object" || msg.senderTabId === tabId) return;

  const { event, payload, senderTabId } = msg;

  if (event === "presence" && payload) {
    if (payload.leave) {
      remotePeers.delete(senderTabId);
      pruneTypingForSender(senderTabId);
      pruneRowFocusForSender(senderTabId);
      emit("presence", getPresence());
      emit("typing", { room: null });
      emit("row-focus", { tableName: null });
      return;
    }
    remotePeers.set(senderTabId, {
      ...payload,
      tabId: senderTabId,
      lastSeen: Date.now(),
    });
    emit("presence", getPresence(payload.room));
    return;
  }

  if (event === "me" && payload?.profile) {
    if (payload.profile.id === me.id) {
      me = { ...me, ...payload.profile, color: sanitizeColor(payload.profile.color, me.id) };
      saveLocalProfile(me);
      emit("me", getMe());
    }
    const existing = remotePeers.get(senderTabId);
    if (existing) {
      remotePeers.set(senderTabId, { ...existing, ...payload.profile, lastSeen: Date.now() });
    }
    emit("presence", getPresence());
    return;
  }

  if (event === "typing" && payload) {
    const room = payload.room || "studio";
    const key = `${room}:${senderTabId}`;
    if (payload.isTyping) {
      typingState.set(key, {
        room,
        id: payload.id,
        name: payload.name,
        color: sanitizeColor(payload.color, payload.id),
        senderKey: senderTabId,
        expiresAt: Date.now() + TYPING_TTL_MS,
      });
    } else {
      typingState.delete(key);
    }
    emit("typing", { room, users: getTyping(room) });
    emit("presence", getPresence(room));
    return;
  }

  if (event === "row-focus" && payload) {
    const tableName = payload.tableName || "default";
    const key = `${tableName}:${senderTabId}`;
    if (payload.rowKey) {
      rowFocusState.set(key, {
        tableName,
        rowKey: payload.rowKey,
        id: payload.id,
        name: payload.name,
        color: sanitizeColor(payload.color, payload.id),
        senderKey: senderTabId,
        updatedAt: Date.now(),
      });
    } else {
      rowFocusState.delete(key);
    }
    emit("row-focus", { tableName, focus: getRowFocus(tableName) });
    return;
  }

  // Forward domain events ("chat", "table", etc.) to local listeners
  emit(event, payload);
}

function pruneTypingForSender(senderKey) {
  for (const [key, entry] of typingState.entries()) {
    if (entry.senderKey === senderKey) typingState.delete(key);
  }
}

function pruneRowFocusForSender(senderKey) {
  for (const [key, entry] of rowFocusState.entries()) {
    if (entry.senderKey === senderKey) rowFocusState.delete(key);
  }
}

function pruneExpired() {
  const now = Date.now();
  let presenceChanged = false;
  let typingChanged = false;

  for (const [key, peer] of remotePeers.entries()) {
    if (now - peer.lastSeen > PRESENCE_TTL_MS) {
      remotePeers.delete(key);
      presenceChanged = true;
    }
  }

  for (const [key, entry] of typingState.entries()) {
    if (now >= entry.expiresAt) {
      typingState.delete(key);
      typingChanged = true;
    }
  }

  for (const [key, entry] of rowFocusState.entries()) {
    if (now - entry.updatedAt > PRESENCE_TTL_MS) {
      rowFocusState.delete(key);
    }
  }

  if (typingChanged) emit("typing", { room: null });
  if (presenceChanged || typingChanged) emit("presence", getPresence());
}

export function getMe() {
  return { ...me };
}

export function updateMe(patch) {
  if (!patch || typeof patch !== "object") return getMe();
  const next = { ...me };
  if (typeof patch.name === "string" && patch.name.trim()) {
    next.name = patch.name.trim().slice(0, 48);
  }
  if (typeof patch.role === "string" && patch.role.trim()) {
    next.role = patch.role.trim().slice(0, 32);
  }
  if (typeof patch.status === "string") {
    next.status = patch.status.trim().slice(0, 64);
  }
  if (typeof patch.color === "string" && patch.color.trim()) {
    next.color = sanitizeColor(patch.color, next.id);
  }
  me = next;
  saveLocalProfile(me);
  emit("me", getMe());
  emit("presence", getPresence());
  broadcast("me", { profile: getMe() });
  publishPresence();
  return getMe();
}

export function setActivity(room, activity) {
  const key = room || "studio";
  if (activity) {
    roomActivities.set(key, String(activity).trim());
  } else {
    roomActivities.delete(key);
  }
  touchInteraction();
  emit("presence", getPresence(key));
  publishPresence(key);
}

export function setTyping(room, isTyping) {
  const key = room || "studio";
  const existingTimer = typingTimers.get(key);
  if (existingTimer) {
    clearTimeout(existingTimer);
    typingTimers.delete(key);
  }

  const stateKey = `${key}:${tabId}`;
  if (isTyping) {
    touchInteraction();
    typingState.set(stateKey, {
      room: key,
      id: me.id,
      name: me.name,
      color: me.color,
      senderKey: tabId,
      expiresAt: Date.now() + TYPING_TTL_MS,
    });
    typingTimers.set(
      key,
      setTimeout(() => {
        setTyping(key, false);
      }, TYPING_TTL_MS),
    );
  } else {
    typingState.delete(stateKey);
  }

  broadcast("typing", {
    room: key,
    isTyping: Boolean(isTyping),
    id: me.id,
    name: me.name,
    color: me.color,
  });
  emit("typing", { room: key, users: getTyping(key) });
  emit("presence", getPresence(key));
}

export function getTyping(room) {
  const key = room || "studio";
  const now = Date.now();
  const result = [];
  for (const [entryKey, entry] of typingState.entries()) {
    if (now >= entry.expiresAt) {
      typingState.delete(entryKey);
      continue;
    }
    if (entry.room === key && entry.senderKey !== tabId) {
      result.push({ id: entry.id, name: entry.name, color: entry.color });
    }
  }
  return result;
}

export function setRowFocus(tableName, rowKey) {
  const table = tableName || "default";
  const stateKey = `${table}:${tabId}`;
  if (rowKey) {
    touchInteraction();
    rowFocusState.set(stateKey, {
      tableName: table,
      rowKey: String(rowKey),
      id: me.id,
      name: me.name,
      color: me.color,
      senderKey: tabId,
      updatedAt: Date.now(),
    });
  } else {
    rowFocusState.delete(stateKey);
  }
  broadcast("row-focus", {
    tableName: table,
    rowKey: rowKey ? String(rowKey) : null,
    id: me.id,
    name: me.name,
    color: me.color,
  });
  emit("row-focus", { tableName: table, focus: getRowFocus(table) });
}

export function getRowFocus(tableName) {
  const table = tableName || "default";
  const now = Date.now();
  const byRow = {};
  for (const [entryKey, entry] of rowFocusState.entries()) {
    if (now - entry.updatedAt > PRESENCE_TTL_MS) {
      rowFocusState.delete(entryKey);
      continue;
    }
    if (entry.tableName !== table || entry.senderKey === tabId) continue;
    if (!byRow[entry.rowKey]) byRow[entry.rowKey] = [];
    byRow[entry.rowKey].push({
      id: entry.id,
      name: entry.name,
      color: entry.color,
    });
  }
  return byRow;
}

export function getPresence(room) {
  const now = Date.now();
  const key = room || "studio";
  const activeTypingIds = new Set();
  for (const [entryKey, entry] of typingState.entries()) {
    if (now >= entry.expiresAt) {
      typingState.delete(entryKey);
      continue;
    }
    if (entry.room === key) activeTypingIds.add(entry.id);
  }

  const byId = new Map();

  for (const peer of remotePeers.values()) {
    if (now - peer.lastSeen > PRESENCE_TTL_MS) continue;
    if (peer.id === me.id) continue;
    const isTyping = activeTypingIds.has(peer.id);
    const prev = byId.get(peer.id);
    if (!prev || peer.lastSeen >= prev.lastSeen) {
      byId.set(peer.id, {
        id: peer.id,
        name: peer.name || deriveNameFromId(peer.id),
        role: peer.role || "Member",
        status: peer.status || "In studio",
        activity: isTyping ? "Typing..." : peer.activity || peer.status || `In #${key}`,
        state: isTyping ? "typing" : peer.state || "online",
        color: sanitizeColor(peer.color, peer.id),
        isMe: false,
        lastSeen: peer.lastSeen,
      });
    }
  }

  const myTyping = typingState.has(`${key}:${tabId}`);
  const myEffectiveState = myTyping ? "typing" : myState;
  const myActivity = myTyping
    ? "Typing..."
    : roomActivities.get(key) || me.status || `In #${key}`;

  byId.set(me.id, {
    id: me.id,
    name: me.name,
    role: me.role,
    status: me.status,
    activity: myActivity,
    state: myEffectiveState,
    color: me.color,
    isMe: true,
    lastSeen: now,
  });

  return Array.from(byId.values()).sort((a, b) => {
    if (a.isMe !== b.isMe) return a.isMe ? -1 : 1;
    const rankDiff = (STATE_RANK[a.state] ?? 3) - (STATE_RANK[b.state] ?? 3);
    if (rankDiff !== 0) return rankDiff;
    return a.name.localeCompare(b.name);
  });
}

export function subscribe(event, fn) {
  if (typeof fn !== "function") return () => {};
  let set = listeners.get(event);
  if (!set) {
    set = new Set();
    listeners.set(event, set);
  }
  set.add(fn);
  return () => {
    set.delete(fn);
  };
}

function touchInteraction() {
  lastInteractionAt = Date.now();
  if (myState === "idle") {
    myState = "online";
    emit("presence", getPresence());
    publishPresence();
  }
}

function currentActivityLabel(room) {
  if (room && roomActivities.has(room)) return roomActivities.get(room);
  const first = roomActivities.values().next();
  if (!first.done) return first.value;
  return me.status || "In studio";
}

function publishPresence(room) {
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  const payload = {
    id: me.id,
    name: me.name,
    role: me.role,
    status: me.status,
    activity: currentActivityLabel(room),
    state: myState,
    color: me.color,
    room: room || "studio",
    lastSeen: Date.now(),
  };

  broadcast("presence", payload);

  const db = typeof window !== "undefined" ? window.twenty?.db : null;
  if (db && typeof db.put === "function") {
    db.put({
      collection: PRESENCE_COLLECTION,
      key: presenceKey,
      value: payload,
    }).catch(() => {
      // Expected: db grant may be read-only or unavailable in preview mode.
    });
  }
}

async function pollRemotePresence() {
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
  const db = typeof window !== "undefined" ? window.twenty?.db : null;
  if (!db || typeof db.list !== "function") return;
  try {
    const res = await db.list({ collection: PRESENCE_COLLECTION });
    const items = Array.isArray(res?.items) ? res.items : [];
    const now = Date.now();
    let changed = false;
    for (const item of items) {
      if (!item || item.key === presenceKey || !item.value) continue;
      const val = item.value;
      const seen = Number(val.lastSeen) || 0;
      if (now - seen > PRESENCE_TTL_MS) continue;
      const peerKey = `db:${item.key}`;
      const prev = remotePeers.get(peerKey);
      const isSame =
        prev &&
        prev.name === val.name &&
        prev.role === val.role &&
        prev.status === val.status &&
        prev.activity === val.activity &&
        prev.state === val.state &&
        prev.color === val.color;
      remotePeers.set(peerKey, {
        ...val,
        lastSeen: seen,
      });
      if (!isSame) changed = true;
    }
    if (changed) emit("presence", getPresence());
  } catch {
    // Expected: network or grant errors should not disrupt local presence.
  }
}

async function resolveIdentityOnce() {
  const idApi = typeof window !== "undefined" ? window.twenty?.id : null;
  if (!idApi || typeof idApi.me !== "function") return;
  try {
    const res = await idApi.me();
    if (!res || !res.authenticated || !res.id) return;
    const authId = String(res.id).trim();
    if (!authId) return;
    const saved = loadLocalProfile();
    const isSameUser = saved.id === authId;
    me = {
      id: authId,
      name: isSameUser ? saved.name : deriveNameFromId(authId),
      role: isSameUser ? saved.role : "Member",
      status: isSameUser ? saved.status : "In studio",
      color: isSameUser ? saved.color : avatarColor(authId),
    };
    saveLocalProfile(me);
    emit("me", getMe());
    emit("presence", getPresence());
    publishPresence();
  } catch {
    // Expected: unauthenticated or public viewer falls back to local studio profile.
  }
}

function initLifecycle() {
  if (typeof window === "undefined") return;

  initBroadcastChannel();
  resolveIdentityOnce();
  publishPresence();
  pollRemotePresence();

  const onActivity = () => touchInteraction();
  window.addEventListener("pointerdown", onActivity, { passive: true });
  window.addEventListener("keydown", onActivity, { passive: true });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      const wasIdle = myState === "idle";
      touchInteraction();
      pruneExpired();
      if (!wasIdle) publishPresence();
      pollRemotePresence();
    }
  });

  window.addEventListener("beforeunload", () => {
    broadcast("presence", { leave: true, id: me.id });
    const db = window.twenty?.db;
    if (db && typeof db.delete === "function") {
      db.delete({ collection: PRESENCE_COLLECTION, key: presenceKey }).catch(() => {});
    }
  });

  setInterval(() => {
    const idle = Date.now() - lastInteractionAt >= IDLE_AFTER_MS;
    const nextState = idle ? "idle" : "online";
    if (nextState !== myState) {
      myState = nextState;
      emit("presence", getPresence());
    }
    pruneExpired();
    publishPresence();
    pollRemotePresence();
  }, HEARTBEAT_INTERVAL_MS);
}

initLifecycle();

export const multiplayer = Object.freeze({
  broadcast,
  getMe,
  getPresence,
  getRowFocus,
  getTyping,
  setActivity,
  setRowFocus,
  setTyping,
  subscribe,
  updateMe,
});

export const store = multiplayer;
export default multiplayer;
