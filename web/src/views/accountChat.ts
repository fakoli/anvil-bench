import { useEffect, useMemo, useSyncExternalStore } from "react";
import { ApiError, type AnvilApiClient, type BoardPostKind, type ChatLocation } from "../api";

type Draft = { text: string; kind: BoardPostKind; requestId?: string };
export type ReadingPosition = { seq: number; offset: number };
type Saved = {
  draft: Draft; position: ReadingPosition;
  draftVersion: number; positionVersion: number;
};
type Status = "loading" | "saved" | "pending" | "offline" | "conflict";
const empty: Draft = { text: "", kind: "message" };
type View = { draft: Draft; anchor?: ReadingPosition; status: Status };
const initial: View = { draft: empty, status: "loading" };
const stores = new Map<string, ReturnType<typeof createStore>>();
let opening = Promise.resolve();

export function clearAccountChat() {
  for (const store of stores.values()) store.stop();
  stores.clear();
}

function createStore(api: AnvilApiClient, principal: string, location: ChatLocation) {
  const listeners = new Set<() => void>();
  let current = initial;
  let saved: Saved | undefined;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let writing: Promise<void> | undefined;
  let pendingPosition: ReadingPosition | undefined;
  let dirty = false;
  const legacyKey = "bench.chatDraft." + JSON.stringify([principal, location.bench, location.channel]);
  function migrateDraft() {
    try {
      const d = JSON.parse(sessionStorage.getItem(legacyKey) ?? "null");
      if (typeof d?.text === "string" && d.text && ["message","brief","decision","review"].includes(d.kind)
          && (d.requestId === undefined || typeof d.requestId === "string")) {
        return {text:d.text, kind:d.kind, requestId:d.requestId};
      }
    } catch { /* Optional tab cache. */ }
  }

  function update(next: Partial<View>) {
    if (stopped) return;
    current = { ...current, ...next };
    for (const listener of listeners) listener();
  }
  function request(change: object) {
    return api.request<Saved>("POST", "/me/chat-state", {
      body: { ...location, principal, ...change },
    });
  }

  async function save() {
    while (!stopped && saved && (dirty || pendingPosition)) {
      const draft = dirty ? current.draft : undefined;
      const position = pendingPosition;
      try {
        if (draft) {
          const response = await request({action:"draft", version:saved.draftVersion, draft});
          saved.draftVersion = response.draftVersion;
          dirty = current.draft !== draft;
          if (!dirty) {
            try { sessionStorage.removeItem(legacyKey); } catch { /* Optional cache. */ }
            update({status:"saved"});
          }
        } else {
          const response = await request({action:"position", version:saved.positionVersion, position});
          saved.positionVersion = response.positionVersion;
          if (pendingPosition === position) pendingPosition = undefined;
        }
      } catch (error) {
        if (!draft) {
          pendingPosition = undefined;
          // A stale scroll never wins over a newer reading position.
          continue;
        }
        update({status:error instanceof ApiError && error.status === 409 ? "conflict" : "offline"});
        break;
      }
    }
  }
  function flush() {
    clearTimeout(timer);
    if (!writing && saved && !stopped && current.status !== "conflict") {
      writing = save().finally(() => { writing = undefined; });
    }
    return writing;
  }
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(flush, 250);
  }
  function open() {
    // Serialize rapid channel changes so late responses cannot reorder navigation.
    opening = opening.then(async () => {
      await flush();
      if (stopped || !listeners.size) return;
      try {
        const result = await request({action:"open"});
        if (stopped) return;
        if (dirty && (!saved || saved.draftVersion !== result.draftVersion)) {
          update({status:"conflict"});
          return;
        }
        saved = result;
        // A versioned empty draft is an explicit clear, never a migration target.
        const legacy = !dirty && !result.draftVersion ? migrateDraft() : undefined;
        const draft = dirty ? current.draft : legacy ?? result.draft;
        dirty ||= !!legacy;
        update({draft, anchor:result.position, status:dirty ? "pending" : "saved"});
        if (dirty) void flush();
      } catch {
        update({status:"offline"});
      }
    });
  }

  function write(draft: Draft, immediate = false) {
    if (stopped) return;
    dirty = true;
    update({draft, status:current.status === "conflict" ? "conflict" : saved ? "pending" : "offline"});
    if (immediate) return flush();
    schedule();
  }
  return {
    snapshot: () => current,
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    stop() { stopped = true; clearTimeout(timer); },
    open, flush, write,
    async prepare(draft: Draft) {
      await write(draft, true);
      return !stopped && current.status === "saved" && current.draft === draft;
    },
    reload() { dirty = false; update(initial); open(); },
    move(position: ReadingPosition) {
      if (!saved || stopped) return;
      pendingPosition = position;
      schedule();
    },
    confirm(requestId: string) {
      if (current.draft.requestId === requestId) void write(empty, true);
    },
  };
}

const subscribeNone = () => () => {};
const blank = () => initial;

export function useAccountChat(api: AnvilApiClient, principal?: string, location?: ChatLocation) {
  const { parent, bench, channel, invitation } = location ?? {};
  const store = useMemo(() => {
    if (!principal || !parent || !bench || !channel) return;
    const key = JSON.stringify([principal, parent, bench, channel, invitation]);
    if (!stores.has(key)) stores.set(key, createStore(api, principal, {parent, bench, channel, invitation}));
    return stores.get(key)!;
  }, [api, principal, parent, bench, channel, invitation]);
  const state = useSyncExternalStore(store?.subscribe ?? subscribeNone, store?.snapshot ?? blank);
  useEffect(() => {
    if (!store) return;
    store.open();
    const flush = () => { void store.flush(); };
    const onVisibility = () => { if (document.hidden) flush(); };
    window.addEventListener("pagehide", flush);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("pagehide", flush);
      document.removeEventListener("visibilitychange", onVisibility);
      flush();
    };
  }, [store]);

  if (!store) return null;
  return {
    ...state.draft, ...state, move:store.move, reload:store.reload, retry:store.open,
    edit(text: string, kind = state.draft.kind) { void store.write({text, kind}); },
    prepare(requestId: string) { return store.prepare({...state.draft, requestId}); },
    confirmed:store.confirm,
    discard() { void store.write(empty, true); },
  };
}
