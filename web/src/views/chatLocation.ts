import type { ChannelInvite } from "../api";

// Navigation hints only. The current session's bench list and invitation list decide access.
const prefix = "bench.chatLocation.";
const lastKey = (principal: string) => prefix + JSON.stringify([principal]);

export function channelKeyFor(principal: string, bench: string | null) {
  return prefix + JSON.stringify([principal, bench]);
}

export function lastLocation(principal?: string): { bench?: string; invitation?: string } {
  if (principal) {
    try {
      const saved = JSON.parse(sessionStorage.getItem(lastKey(principal)) ?? "null");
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
    sessionStorage.setItem(lastKey(principal), JSON.stringify({
      bench, invitation: shared && invitationKey(shared),
    }));
  } catch { /* Optional preference. */ }
}

export function clearLocations() {
  try {
    for (const key of Object.keys(sessionStorage)) {
      if (key.startsWith(prefix)) sessionStorage.removeItem(key);
    }
  } catch { /* Storage is optional. */ }
}
