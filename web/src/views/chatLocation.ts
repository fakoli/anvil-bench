import type { BenchesResponse, ChannelInvite } from "../api";

// Navigation hints only. The current session's bench list and invitation list decide access.
const hints = new Map<string, string>();
function getHint(key:string) {
  const current = hints.get(key);
  if (current !== undefined) return current;
  try { return sessionStorage.getItem(key); } catch { return null; }
}
export function channelHint(key:string) { return getHint(key); }
export function rememberChannel(key:string, value:string) {
  hints.set(key, value);
  try { sessionStorage.setItem(key, value); } catch { /* The in-memory hint still works. */ }
}
const prefix = "bench.chatLocation.";
const lastKey = (principal: string) => prefix + JSON.stringify([principal]);

export function channelKeyFor(principal: string, bench: string | null) {
  return prefix + JSON.stringify([principal, bench]);
}

export function lastLocation(principal?: string): { bench?: string; invitation?: string } {
  if (principal) {
    try {
      const saved = JSON.parse(getHint(lastKey(principal)) ?? "null");
      if (typeof saved?.bench === "string") return saved;
    } catch { /* Missing, disabled or invalid storage means start at the server default. */ }
  }
  return {};
}

export function invitationKey(invite: ChannelInvite) {
  return JSON.stringify([invite.invite_id, invite.sandbox_id, invite.channel_id]);
}

export function rememberBench(principal?: string, bench?: string | null, shared?: ChannelInvite) {
  if (!principal || !bench) return;
  try {
    rememberChannel(lastKey(principal), JSON.stringify({
      bench, invitation: shared && invitationKey(shared),
    }));
  } catch { /* Optional preference. */ }
}

// Seed the existing tab hints before mounting chat. Never turn a shared
// shortcut into a full bench selection or bypass the live board list.
export function restoreSelection(principal: string, list: BenchesResponse) {
  const saved = list.chat_resume;
  if (!saved?.parent) return;
  const shared = list.channel_invites?.find(item => !item.outgoing && item.invite_id === saved.invitation &&
    item.sandbox_id === saved.bench && item.channel_id === saved.channel && Date.parse(item.expires_at) > Date.now());
  const authorized = [...list.owned, ...list.invited].some(item => item.sandbox_id === saved.parent);
  if (!authorized || (saved.invitation ? !shared : saved.bench !== saved.parent)) {
    rememberBench(principal, list.owned[0]?.sandbox_id);
    return;
  }
  rememberBench(principal, saved.parent, shared);
  if (!shared) {
    rememberChannel(channelKeyFor(principal, saved.bench), saved.channel);
  }
}

export function clearLocations() {
  hints.clear();
  try {
    for (const key of Object.keys(sessionStorage)) {
      if (key.startsWith(prefix)) sessionStorage.removeItem(key);
    }
  } catch { /* Storage is optional. */ }
}
