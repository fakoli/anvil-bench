import { useEffect, useMemo, useSyncExternalStore } from "react";
import { ApiError, type AnvilApiClient, type BoardPostKind, type ChatLocation } from "../api";

type Draft = { text: string; kind: BoardPostKind; requestId?: string };
export type ReadingPosition = { seq: number; offset: number };
type Saved = {
  draft: Draft; position: ReadingPosition;
  draftVersion: number; positionVersion: number;
};
type Status = "loading" | "saved" | "pending" | "offline" | "conflict" | "denied" | "invalid";
function sameDraft(a: Draft, b: Draft) {
  return a.text === b.text && a.kind === b.kind && a.requestId === b.requestId;
}
const empty: Draft = { text: "", kind: "message" };
type View = { draft: Draft; positionFailed?: boolean | "conflict"; anchor?: ReadingPosition; status: Status };
const byteLength = (text:string) => new TextEncoder().encode(text).length;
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
  let refreshing = false;
  let pendingPosition: ReadingPosition | undefined;
  let dirty = false;
  const legacyKey = "bench.chatDraft." + JSON.stringify([principal, location.bench, location.channel]);
  function migrateDraft() {
    try {
      const d = JSON.parse(sessionStorage.getItem(legacyKey) ?? "null");
      if (typeof d?.text === "string" && d.text && ["message","brief","decision","review"].includes(d.kind)
          && (d.requestId === undefined || typeof d.requestId === "string")) {
        return {text:d.text, kind:d.kind, requestId:d.requestId && byteLength(d.requestId) <= 128 ? d.requestId : undefined};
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

  function syncFailure(error: unknown) {
    if (error instanceof ApiError) {
      if (error.status === 401 || error.status === 403) {
        saved = undefined;
        pendingPosition = undefined;
        dirty = false;
        update({...initial, status:"denied", positionFailed:false, anchor:undefined});
        return;
      }
      if (error.status === 400 || error.status === 413) {
        update({status:"invalid"});
        return;
      }
    }
    update({status:"offline"});
  }

  async function save() {
    while (!stopped && saved && (dirty || (pendingPosition && current.positionFailed !== "conflict"))) {
      const draft = dirty ? current.draft : undefined;
      const position = pendingPosition;
      try {
        if (draft) {
          if (byteLength(draft.text) > 32768) {
            update({status:"invalid"});
            break;
          }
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
          if (current.positionFailed) update({positionFailed:false});
          if (pendingPosition === position) pendingPosition = undefined;
        }
      } catch (error) {
        if (error instanceof ApiError && [400,401,403,413].includes(error.status)) {
          syncFailure(error);
          break;
        }
        if (!draft) {
          if (error instanceof ApiError && error.status === 409) {
            // Hold the latest local scroll until the reader decides which
            // device to follow. A conflicting scroll never blocks drafts.
            update({positionFailed:"conflict"});
          } else {
            update({positionFailed:true});
            if (!dirty) break;
          }
          continue;
        }
        update({status:error instanceof ApiError && error.status === 409 ? "conflict" : "offline"});
        break;
      }
    }
  }
  function flush() {
    clearTimeout(timer);
    if (!refreshing && !writing && saved && !stopped && current.status !== "conflict" && current.status !== "invalid") {
      writing = save().finally(() => { writing = undefined; });
    }
    return writing;
  }
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(flush, 250);
  }
  function open(saveHere = false) {
    const positionBeforeOpen = pendingPosition;
    // Serialize rapid channel changes so late responses cannot reorder navigation.
    opening = opening.then(async () => {
      await flush();
      if (stopped || !listeners.size) return;
      refreshing = true;
      try {
        const result = await request({action:"open"});
        if (stopped) return;
        if (dirty && (saved?.draftVersion ?? 0) !== result.draftVersion) {
          if (!sameDraft(current.draft, result.draft)) {
            update({status:"conflict"});
            return;
          }
          dirty = false;
        }
        if (!saveHere && pendingPosition === positionBeforeOpen &&
            saved?.positionVersion !== result.positionVersion) pendingPosition = undefined;
        saved = result;
        // A versioned empty draft is an explicit clear, never a migration target.
        const legacy = !dirty && !result.draftVersion ? migrateDraft() : undefined;
        const draft = dirty ? current.draft : legacy ?? result.draft;
        dirty ||= !!legacy;
        update({draft, anchor:pendingPosition ?? result.position, positionFailed:false, status:dirty ? "pending" : "saved"});
      } catch (error) {
        syncFailure(error);
        return;
      } finally {
        refreshing = false;
      }
      if (dirty || pendingPosition) void flush();
    });
  }

  function write(draft: Draft, immediate = false) {
    if (stopped || current.status === "denied") return;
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
    async prepare(original: Draft, requestId: string) {
      if (!saved && !refreshing) open();
      if (refreshing || !saved) await opening;
      if (!sameDraft(original, current.draft) || current.status === "conflict") return false;
      const draft = {...original, requestId};
      await write(draft, true);
      // A sync outage must not disable explicit posting. The post keeps
      // its own request ID and only the matching confirmation clears it.
      return !stopped && current.draft === draft && !["denied","conflict"].includes(current.status);
    },
    reload() { dirty = false; update(initial); open(); },
    move(position: ReadingPosition) {
      if (!saved || stopped) return;
      pendingPosition = position;
      schedule();
    },
    confirm(requestId: string) {
      if (current.draft.requestId !== requestId) return;
      void write(empty, true);
      // An initial outage may have left us without a version. Retry
      // the open before clearing and keep a different server draft intact.
      if (!saved && !refreshing && !stopped) open();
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
    const reconnect = () => { if (store.snapshot().status === "offline") store.open(); else flush(); };
    window.addEventListener("pagehide", flush);
    window.addEventListener("online", reconnect);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("pagehide", flush);
      window.removeEventListener("online", reconnect);
      document.removeEventListener("visibilitychange", onVisibility);
      flush();
    };
  }, [store]);

  if (!store) return null;
  return {
    ...state.draft, ...state, tooLarge:byteLength(state.draft.text) > 32768, move:store.move, reload:store.reload,
    retryPosition() { if (state.positionFailed === "conflict") store.open(true); else void store.flush(); },
    retry() { store.open(); },
    edit(text: string, kind = state.draft.kind) { void store.write({text, kind}); },
    prepare(requestId: string) { return store.prepare(state.draft, requestId); },
    confirmed:store.confirm,
    discard() { void store.write(empty, true); },
  };
}
