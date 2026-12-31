import { useMemo, useSyncExternalStore } from "react";
import { clearAccountChat } from "./accountChat";
import type { BoardPostKind } from "../api";

type Draft = { text: string; kind: BoardPostKind; requestId?: string };
const empty: Draft = { text: "", kind: "message" };
const prefix = "bench.chatDraft.";

function readDraft(key: string): Draft {
  try {
    const saved = JSON.parse(sessionStorage.getItem(key) ?? "null");
    if (typeof saved?.text === "string" && ["message", "brief", "decision", "review"].includes(saved.kind)
      && (saved.requestId === undefined || typeof saved.requestId === "string")) return saved;
  } catch { /* Storage can be unavailable or malformed. */ }
  return empty;
}

// A delayed confirmation must reach the same draft even after leaving and returning to the bench.
function createDraft(key: string | null) {
  let current = key ? readDraft(key) : empty;
  const listeners = new Set<() => void>();
  return {
    snapshot: () => current,
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    write(next: Draft) {
      current = next;
      if (key && drafts.get(key) === this) {
        try {
          if (next.text) sessionStorage.setItem(key, JSON.stringify(next));
          else sessionStorage.removeItem(key);
        } catch {
          // A full store must not resurrect an older version after refresh.
          try { sessionStorage.removeItem(key); } catch { /* Storage is disabled. */ }
        }
      }
      listeners.forEach(listener => listener());
    },
  };
}

const drafts = new Map<string, ReturnType<typeof createDraft>>();

export function clearChatDrafts() {
  clearAccountChat();
  drafts.clear();
  try {
    for (const key of Object.keys(sessionStorage)) {
      if (key.startsWith(prefix)) sessionStorage.removeItem(key);
    }
  } catch { /* Storage is optional. */ }
}

export function useChatDraft(principal: string | undefined, bench: string | null, channel: string | null) {
  const store = useMemo(() => {
    if (!principal || !channel) return createDraft(null);
    const key = prefix + JSON.stringify([principal, bench, channel]);
    if (!drafts.has(key)) drafts.set(key, createDraft(key));
    return drafts.get(key)!;
  }, [principal, bench, channel]);
  const draft = useSyncExternalStore(store.subscribe, store.snapshot);
  return {
    ...draft,
    edit(text: string, kind = draft.kind) { store.write({ text, kind }); },
    sending(requestId: string) { store.write({ ...draft, requestId }); },
    confirmed(requestId: string) {
      if (store.snapshot().requestId === requestId) store.write(empty);
    },
  };
}
