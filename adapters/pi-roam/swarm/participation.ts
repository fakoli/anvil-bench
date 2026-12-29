import { channelCoordinator, expired } from "./agent-prompt.ts";
import { participationLevels, type Participation, type SwarmMember } from "./contract.ts";

function researcher(member: SwarmMember) {
  return /\bresearch(?:er)?\b/i.test(member.roleTitle);
}

export function participation(member: SwarmMember, members: SwarmMember[]): Participation {
  if (member.conversation?.startsWith("project:")) return "direct";
  const requested = member.budget.participation ??
    (channelCoordinator(member) ? "balanced" : researcher(member) ? "proactive" : "direct");
  if ((member.owner?.id ?? "bench") === "bench") return requested;
  const limit = members.find(channelCoordinator)?.budget.guestParticipationLimit ?? "direct";
  return participationLevels.indexOf(requested) > participationLevels.indexOf(limit) ? limit : requested;
}

// One candidate, one inference. A room-wide work order still belongs to the host.
export function roomResponder(members: SwarmMember[], body: string) {
  const order = /^(?:(?:can|could|would) you\s+)?(?:please\s+)?(?:delegate|assign|ask|have|coordinate|plan|implement|build|create|review|draft|inspect|check|summarize|write|propose)\b/i.test(body.trim()) ||
    /\b(?:prd|repo(?:sitory)?|worktree)\b/i.test(body);
  const question = order || /[?？]|\b(?:blocked|stuck|help|failing)\b/i.test(body);
  const link = /https?:\/\//i.test(body);
  const words = new Set(body.toLowerCase().match(/[\p{L}\p{N}]+/gu));
  let fallback: SwarmMember | undefined;
  let candidate: SwarmMember | undefined;
  let best = 0;
  for (const member of members) {
    if (member.archived || member.paused || expired(member)) continue;
    const level = participation(member, members);
    if (level === "direct" || (level === "reserved" && !question)) continue;
    if (channelCoordinator(member)) {
      fallback = member;
      continue;
    }
    if (order) continue;
    // Match specialties and the owner's "when to use" text, never private instructions.
    const terms = new Set((member.roleTitle + " " + (member.budget.trigger ?? "")).toLowerCase().match(/[\p{L}\p{N}]+/gu));
    let score = link && researcher(member) ? 2 : 0;
    for (const term of terms) {
      if (term.length >= 3 && !/^(the|and|for|when|with|this|that|about|help|from|use|questions|please)$/.test(term) && words.has(term)) score++;
    }
    if (level === "balanced" && !question && !link) continue;
    if (level === "collaborative" && score) score++;
    if (score > best) {
      best = score;
      candidate = member;
    }
  }
  return candidate ?? fallback;
}

const initiative = {
  direct: "",
  reserved: "Only answer a clear, unanswered request for help where your expertise is essential.",
  balanced: "Answer concrete requests or offer a specific, high-value insight that would materially help now.",
  proactive: "Volunteer useful evidence, risks or alternatives in your specialty, including on shared links. Never claim you opened a link.",
  collaborative: "Join work discussions as a teammate. Build on a point, connect ideas or suggest a specific next step.",
};

export function replyStyle(member: SwarmMember, level?: Participation) {
  const length = member.budget.responseLength;
  return [
    ...(level ? [
      "This is open channel conversation. " + initiative[level] +
      " For social chat, acknowledgments, routine status, people addressing each other or nothing new to add, return only [SILENT]. Never offer generic help.",
    ] : []),
    length === "brief" ? "Prefer one or two short sentences unless the task requires more." :
      length === "detailed" ? "Include relevant reasons and a concrete example when useful." : "Be concise.",
    member.budget.askFollowUps === false ? "Skip optional questions. Ask only for required decisions." :
      "Ask a follow-up only if it unlocks useful work.",
  ];
}
