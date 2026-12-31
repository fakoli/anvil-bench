import { createPortal } from "react-dom";
import { ChannelNavigation, type ToastKind } from "../components/Shell";
import { DirectoryPicker } from "../components/DirectoryPicker";
import { Icon } from "../components/Icon";
import {
  useCallback,
  useContext,
  useLayoutEffect,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import {
  AnvilApiClient,
  ApiError,
  api as defaultApi,
  mapPlainLanguageError,
  type BenchResponse,
  type BoardPostKind,
  type ChannelInvite,
  type MutateSwarmMemberRequest,
  type RuntimeBridgeMessage,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import { type PromptLayers, ThinkingLevel, DEFAULT_CONTEXT, MAX_CONTEXT, ToolPicker } from "./WorkTools";
import { AgentProfile, agentLabel } from "./AgentProfile";
import { channelTimeline, type ChannelPost } from "./channelThreads";
import { ChannelProject, type ProjectState } from "./ChannelProject";
import { InlineQuestions, chatQuestions } from "./InlineQuestions";
import { StatePanel } from "./StatePanel";
import "./SwarmBoard.css";
import { extractMentions, scanMentionSpans } from "../../../adapters/pi-roam/swarm/mentions";
export { extractMentions };
import { ChatMarkdown } from "./ChatMarkdown";
import { channelHint, rememberChannel, channelKeyFor, invitationKey, lastLocation, rememberBench } from "./chatLocation";
import { accessLabel, ChannelAccess } from "./ChannelAccess";
import { useAccountChat } from "./accountChat";
import { useChatDraft } from "./chatDrafts";
import { ComposerFormatting } from "./ComposerFormatting";

export type WorkspaceMode = "inherit" | "branch" | "share";
export type BudgetLimitAction = "pause" | "fallback-local";
export type SwarmStatus = "active" | "paused" | "completed";
export type BoardFilterKind = "all" | BoardPostKind;

export interface RoleBudget {
  allowedProviders: string[];
  maxTokens: number;
  onLimit: BudgetLimitAction;
  contextTokens?: number;
  memoryMessages?: number;
  workTools?: string[];
  thinking?: string;
  participation?: string;
  guestParticipationLimit?: string;
  responseLength?: string;
  cooldownSeconds?: number;
  askFollowUps?: boolean;
  instructions?: string;
  trigger?: string;
  lifetimeMinutes?: number;
}

export interface PolicyConfig {
  defaultModel: string;
  allowedProviders: string[];
  meteredProviders: string[];
  requireOptInForMetered: boolean;
  maxWorkers: number;
  defaultOnLimit: BudgetLimitAction;
  defaultMaxTokens?: number;
}

export interface SwarmMember {
  owner?: { id: string; username: string };
  name: string;
  roleId: string;
  roleTitle: string;
  roleSource: string;
  conversation: string | null;
  workspaceMode: WorkspaceMode;
  worktreePath: string | null;
  model: string | null;
  budget: RoleBudget;
  tokensUsed: number;
  paused: boolean;
  fallbackActive: boolean;
  archived: boolean;
  joinedAt: number;
}

export interface BoardPost {
  seq: number;
  at: number;
  from: string;
  kind: BoardPostKind;
  body: string;
  mentions: string[];
  requestId: string | null;
}

export interface SwarmSummary {
  id: string;
  goal: string;
  status: SwarmStatus;
  members: SwarmMember[];
  posts: BoardPost[];
  policy: PolicyConfig;
  availableModels: string[];
}

export interface SwarmBoardProps {
  visible?: boolean;
  context?: WorkspaceSlotContext;
  api?: AnvilApiClient;
  bench?: BenchResponse | null;
  notify?: (message: string, kind?: ToastKind) => void;
  fetchImpl?: typeof fetch;
  onOpenConversation?: (conversationKey: string, memberName: string) => void;
  onBridgeMessage?: (message: RuntimeBridgeMessage) => void;
  runtimeOrigin?: string;
  availableModels?: string[];
  windowSize?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  batchWindowMs?: number;
}

type MobilePane = "state" | "board" | "roster";
type SseState = "connecting" | "live" | "reconnecting" | "offline";

const PRIMARY_FILTER_TABS: Array<{ id: BoardFilterKind; label: string }> = [
  { id: "all", label: "All" },
  { id: "message", label: "Messages" },
  { id: "decision", label: "Decisions" },
  { id: "review", label: "Reviews" },
];

const MORE_FILTER_KINDS: Array<{ id: BoardPostKind; label: string }> = [
  { id: "brief", label: "Briefs" },
  { id: "budget", label: "Budget" },
  { id: "system", label: "System" },
];

const MOBILE_PANES: readonly MobilePane[] = ["state", "board", "roster"];

const COMMAND_PREFIX = /^\/[a-z]*$/i;

const COMPOSER_KINDS: Array<{ id: BoardPostKind; label: string }> = [
  { id: "message", label: "Message" },
  { id: "brief", label: "Brief" },
  { id: "decision", label: "Decision" },
  { id: "review", label: "Review" },
];

const DEFAULT_POLICY: PolicyConfig = {
  defaultModel: "anvil/llm.primary",
  allowedProviders: ["anvil"],
  meteredProviders: [],
  requireOptInForMetered: true,
  maxWorkers: 4,
  defaultOnLimit: "pause",
  defaultMaxTokens: 200000,
};

const DEFAULT_ROLES: Array<{
  roleId: string;
  label: string;
  workspaceMode: WorkspaceMode;
}> = [
  { roleId: "specialist", label: "Specialist", workspaceMode: "inherit" },
  { roleId: "prd-lead", label: "PRD Lead (prd-lead)", workspaceMode: "inherit" },
  { roleId: "implementer", label: "Implementer (implementer)", workspaceMode: "branch" },
  { roleId: "verifier", label: "Verifier (verifier)", workspaceMode: "inherit" },
  { roleId: "monitor", label: "Monitor (monitor)", workspaceMode: "inherit" },
];

const SAFE_MEMBER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const RESERVED_BOT_HANDLES = new Set(["all"]);
const ACTIVE_MENTION_QUERY_RE = /(?:^|[\s(])@([a-z0-9_-]{0,32})$/i;

// Module-level stable default fetch wrapper so SSE useEffect never tears down on re-render.
const defaultSseFetch: typeof fetch = (...args) => globalThis.fetch(...args);

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function parseOrigin(urlStr?: string): string {
  const fallback =
    typeof window !== "undefined" &&
    window.location?.origin?.startsWith("https:")
      ? window.location.origin
      : "https://bench.example.test";
  if (!urlStr) return fallback;
  try {
    const parsed = new URL(urlStr, fallback);
    if (parsed.protocol === "https:") {
      return parsed.origin;
    }
  } catch {
    // Fall back to canonical single-origin bench URL.
  }
  return fallback;
}

function generateRequestId(prefix = "req"): string {
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.randomUUID === "function"
  ) {
    return `${prefix}-${globalThis.crypto.randomUUID()}`;
  }
  const rand = Math.random().toString(36).slice(2, 10);
  return `${prefix}-${Date.now()}-${rand}`;
}

function isValidPostKind(value: unknown): value is BoardPostKind {
  return (
    value === "message" ||
    value === "brief" ||
    value === "decision" ||
    value === "review" ||
    value === "budget" ||
    value === "system"
  );
}

function isValidWorkspaceMode(value: unknown): value is WorkspaceMode {
  return value === "inherit" || value === "branch" || value === "share";
}

function isValidOnLimit(value: unknown): value is BudgetLimitAction {
  return value === "pause" || value === "fallback-local";
}

function applyPolicyPatch(
  raw: unknown,
  fallback: PolicyConfig
): PolicyConfig | null {
  const rec = asRecord(raw);
  if (!rec) return null;

  let changed = false;
  let defaultModel = fallback.defaultModel;
  if (typeof rec.defaultModel === "string" && rec.defaultModel.trim()) {
    defaultModel = rec.defaultModel.trim();
    changed = true;
  }

  let allowedProviders = fallback.allowedProviders;
  if (Array.isArray(rec.allowedProviders)) {
    const valid = rec.allowedProviders.filter(
      (p): p is string => typeof p === "string" && p.trim().length > 0
    );
    if (valid.length > 0) {
      allowedProviders = valid;
      changed = true;
    }
  }

  let meteredProviders = fallback.meteredProviders;
  if (Array.isArray(rec.meteredProviders)) {
    meteredProviders = rec.meteredProviders.filter(
      (p): p is string => typeof p === "string" && p.trim().length > 0
    );
    changed = true;
  }

  let requireOptInForMetered = fallback.requireOptInForMetered;
  if (typeof rec.requireOptInForMetered === "boolean") {
    requireOptInForMetered = rec.requireOptInForMetered;
    changed = true;
  }

  let maxWorkers = fallback.maxWorkers;
  if (
    typeof rec.maxWorkers === "number" &&
    Number.isFinite(rec.maxWorkers) &&
    rec.maxWorkers >= 1
  ) {
    maxWorkers = Math.trunc(rec.maxWorkers);
    changed = true;
  }

  let defaultOnLimit = fallback.defaultOnLimit;
  if (isValidOnLimit(rec.defaultOnLimit)) {
    defaultOnLimit = rec.defaultOnLimit;
    changed = true;
  }

  let defaultMaxTokens = fallback.defaultMaxTokens;
  if (
    typeof rec.defaultMaxTokens === "number" &&
    Number.isFinite(rec.defaultMaxTokens) &&
    rec.defaultMaxTokens >= 0
  ) {
    defaultMaxTokens = Math.trunc(rec.defaultMaxTokens);
    changed = true;
  }

  if (!changed) return null;

  return {
    defaultModel,
    allowedProviders,
    meteredProviders,
    requireOptInForMetered,
    maxWorkers,
    defaultOnLimit,
    defaultMaxTokens,
  };
}

function normalizePolicy(
  raw: unknown,
  fallback: PolicyConfig = DEFAULT_POLICY
): PolicyConfig {
  return applyPolicyPatch(raw, fallback) ?? { ...fallback };
}

const participationOptions = [
  ["direct", "Direct only", "Wait for a mention, broadcast or assignment."],
  ["reserved", "Reserved", "Help with clear questions or blockers."],
  ["balanced", "Balanced", "Add a useful insight when it matters."],
  ["proactive", "Proactive", "Suggest evidence, risks or alternatives on topic."],
  ["collaborative", "Collaborative", "Join work discussions and suggest next steps."],
];
const levelIndex = (level: string) => Math.max(0, participationOptions.findIndex(([value]) => value === level));
const levelOptions = participationOptions.map(([value, label]) => <option key={value} value={value}>{label}</option>);

function defaultParticipation(role: string, title: string, guest: boolean) {
  if (role === "coordinator" && !guest) return "balanced";
  return /\bresearch(?:er)?\b/i.test(title) ? "proactive" : "direct";
}

function ParticipationSettings({ budget, role, title, guestLimit }: {
  budget?: RoleBudget; role: string; title: string; guestLimit?: string;
}) {
  const [choice, setChoice] = useState(budget?.participation);
  const selected = choice ?? defaultParticipation(role, title, !!guestLimit);
  const effective = guestLimit && levelIndex(guestLimit) < levelIndex(selected) ? guestLimit : selected;
  return (
    <fieldset className="agent-limits">
      <legend>Channel conversation</legend>
      <div className="form-grid-2">
        <label>Participation
          <select className="input" name="participation" value={selected}
            onChange={event => setChoice(event.currentTarget.value)}>{levelOptions}</select>
        </label>
        <label>Reply length
          <select className="input" name="responseLength" defaultValue={budget?.responseLength ?? "standard"}>
            <option value="brief">Brief</option>
            <option value="standard">Standard</option>
            <option value="detailed">Detailed</option>
          </select>
        </label>
      </div>
      <p className="hint" role="status">
        {guestLimit && <>Guest limit here · {participationOptions[levelIndex(guestLimit)][1]}. </>}
        {participationOptions[levelIndex(effective)][2]}
      </p>
      <div className="form-grid-2">
        <label>Cooldown (seconds)
          <input className="input" name="cooldownSeconds" type="number" min={0} max={3600}
            required defaultValue={budget?.cooldownSeconds ?? 60} />
        </label>
        <label className="checkbox-row">
          <input type="checkbox" name="askFollowUps" defaultChecked={budget?.askFollowUps ?? true} />
          Ask follow-up questions
        </label>
      </div>
      <small className="hint">Cooldown spaces out unprompted replies. Set 0 to turn it off.</small>
    </fieldset>
  );
}

function AgentLimits({ budget, enabled }: { budget?: RoleBudget; enabled: boolean }) {
  return (
    <fieldset className="agent-limits" disabled={!enabled}>
      <legend>Channel memory and lifetime</legend>
      {!enabled && <p className="hint">This board doesn’t run agents. These settings require agent chat.</p>}
      <div className="form-grid-2">
        <label>Context window (tokens)
          <input className="input" name="contextTokens" type="number" required min={1024} max={MAX_CONTEXT}
            defaultValue={budget?.contextTokens ?? DEFAULT_CONTEXT} />
        </label>
        <label>Memory (prior messages)
          <input className="input" name="memoryMessages" type="number" required min={0} max={200}
            defaultValue={budget?.memoryMessages ?? 24} />
        </label>
        <label>Lifetime (minutes, 0 for unlimited)
          <input className="input" name="lifetimeMinutes" type="number" required min={0} max={525600}
            defaultValue={budget?.lifetimeMinutes ?? 0} />
        </label>
        <ThinkingLevel value={budget?.thinking} />
      </div>
    </fieldset>
  );
}

function TokenBudgetFields({ prefix, disabled, maxTokens, setMaxTokens, onLimit, setOnLimit }: {
  prefix: "hire" | "budget";
  disabled: boolean;
  maxTokens: string;
  setMaxTokens: (value: string) => void;
  onLimit: BudgetLimitAction;
  setOnLimit: (value: BudgetLimitAction) => void;
}) {
  if (disabled) return <p className="muted">Token budgets are off in Members. Saved limits are unchanged.</p>;
  return (
    <div className="form-grid-2">
      <div>
        <label className="label" htmlFor={prefix + "-max-tokens"}>Max tokens</label>
        <input id={prefix + "-max-tokens"} className="input tabular" type="number" min={0} step={1}
          value={maxTokens} onChange={event => setMaxTokens(event.target.value)} required />
      </div>
      <div>
        <label className="label" htmlFor={prefix + "-on-limit"}>On token limit</label>
        <select id={prefix + "-on-limit"} className="input" value={onLimit}
          onChange={event => setOnLimit(event.target.value as BudgetLimitAction)}>
          <option value="pause">pause (halt &amp; alert)</option>
          <option value="fallback-local">fallback-local (switch to local default)</option>
        </select>
      </div>
    </div>
  );
}

function readPreferences(form: HTMLFormElement) {
  const data = new FormData(form);
  return {
    thinking: String(data.get("thinking") ?? "auto"),
    instructions: String(data.get("instructions") ?? ""),
    trigger: String(data.get("trigger") ?? ""),
  };
}

function readAgentLimits(form: HTMLFormElement) {
  const data = new FormData(form);
  return {
    ...readPreferences(form),
    participation: String(data.get("participation")),
    cooldownSeconds: Number(data.get("cooldownSeconds")),
    responseLength: String(data.get("responseLength")),
    askFollowUps: data.has("askFollowUps"),
    contextTokens: Number(data.get("contextTokens")),
    memoryMessages: Number(data.get("memoryMessages")),
    ...(data.has("toolCatalog") && { workTools: data.getAll("workTools").map(String) }),
    lifetimeMinutes: Number(data.get("lifetimeMinutes")),
  };
}

function normalizeBudget(
  raw: unknown,
  policy: PolicyConfig,
  fallback?: RoleBudget
): RoleBudget {
  const rec = asRecord(raw);
  const allowedProviders =
    rec && Array.isArray(rec.allowedProviders)
      ? rec.allowedProviders.filter((p): p is string => typeof p === "string" && p.trim().length > 0)
      : (fallback?.allowedProviders ?? policy.allowedProviders);

  const maxTokens =
    rec && typeof rec.maxTokens === "number" && Number.isFinite(rec.maxTokens) && rec.maxTokens >= 0
      ? Math.trunc(rec.maxTokens)
      : (fallback?.maxTokens ?? policy.defaultMaxTokens ?? 200000);

  const onLimit =
    rec && isValidOnLimit(rec.onLimit)
      ? rec.onLimit
      : (fallback?.onLimit ?? policy.defaultOnLimit);

  return {
    allowedProviders,
    maxTokens,
    onLimit,
    contextTokens: typeof rec?.contextTokens === "number" ? rec.contextTokens : fallback?.contextTokens,
    instructions: typeof rec?.instructions === "string" ? rec.instructions : fallback?.instructions,
    participation: typeof rec?.participation === "string" ? rec.participation : fallback?.participation,
    guestParticipationLimit: typeof rec?.guestParticipationLimit === "string" ? rec.guestParticipationLimit : fallback?.guestParticipationLimit,
    responseLength: typeof rec?.responseLength === "string" ? rec.responseLength : fallback?.responseLength,
    cooldownSeconds: typeof rec?.cooldownSeconds === "number" ? rec.cooldownSeconds : fallback?.cooldownSeconds,
    askFollowUps: typeof rec?.askFollowUps === "boolean" ? rec.askFollowUps : fallback?.askFollowUps,
    trigger: typeof rec?.trigger === "string" ? rec.trigger : fallback?.trigger,
    thinking: typeof rec?.thinking === "string" ? rec.thinking : fallback?.thinking,
    workTools: Array.isArray(rec?.workTools) ? rec.workTools.filter((id): id is string => typeof id === "string") : fallback?.workTools,
    memoryMessages: typeof rec?.memoryMessages === "number" ? rec.memoryMessages : fallback?.memoryMessages,
    lifetimeMinutes: typeof rec?.lifetimeMinutes === "number" ? rec.lifetimeMinutes : fallback?.lifetimeMinutes,
  };
}

function normalizeMember(raw: unknown, policy: PolicyConfig): SwarmMember | null {
  const rec = asRecord(raw);
  if (!rec) return null;
  const name =
    typeof rec.name === "string" && rec.name.trim() ? rec.name.trim() : "";
  if (!name) return null;

  const roleId =
    typeof rec.roleId === "string" && rec.roleId.trim()
      ? rec.roleId.trim()
      : "implementer";
  const roleTitle =
    typeof rec.roleTitle === "string" && rec.roleTitle.trim()
      ? rec.roleTitle.trim()
      : roleId;
  const roleSource =
    typeof rec.roleSource === "string" && rec.roleSource.trim()
      ? rec.roleSource.trim()
      : "local";
  const conversation =
    typeof rec.conversation === "string" && rec.conversation.trim()
      ? rec.conversation.trim()
      : null;
  const workspaceMode = isValidWorkspaceMode(rec.workspaceMode)
    ? rec.workspaceMode
    : "inherit";
  const worktreePath =
    typeof rec.worktreePath === "string" && rec.worktreePath.trim()
      ? rec.worktreePath.trim()
      : null;
  const model =
    typeof rec.model === "string" && rec.model.trim() ? rec.model.trim() : null;
  const tokensUsed =
    typeof rec.tokensUsed === "number" && Number.isFinite(rec.tokensUsed) && rec.tokensUsed >= 0
      ? Math.trunc(rec.tokensUsed)
      : 0;
  const joinedAt =
    typeof rec.joinedAt === "number" && Number.isFinite(rec.joinedAt) && rec.joinedAt >= 0
      ? Math.trunc(rec.joinedAt)
      : 0;

  const owner = asRecord(rec.owner);
  return {
    owner: typeof owner?.id === "string" && typeof owner.username === "string"
      ? { id: owner.id, username: owner.username } : undefined,
    name,
    roleId,
    roleTitle,
    roleSource,
    conversation,
    workspaceMode,
    worktreePath,
    model,
    budget: normalizeBudget(rec.budget, policy),
    tokensUsed,
    paused: Boolean(rec.paused),
    fallbackActive: Boolean(rec.fallbackActive),
    archived: Boolean(rec.archived),
    joinedAt,
  };
}

function normalizePost(raw: unknown): BoardPost | null {
  const rec = asRecord(raw);
  if (!rec) return null;
  const seq =
    typeof rec.seq === "number" && Number.isFinite(rec.seq) && rec.seq >= 1
      ? Math.trunc(rec.seq)
      : null;
  const body = typeof rec.body === "string" ? rec.body : "";
  if (seq === null || body.length === 0) return null;

  const at =
    typeof rec.at === "number" && Number.isFinite(rec.at) && rec.at >= 0
      ? Math.trunc(rec.at)
      : Date.now();
  const from =
    typeof rec.from === "string" && rec.from.trim() ? rec.from.trim() : "system";
  const kind: BoardPostKind = isValidPostKind(rec.kind) ? rec.kind : "message";
  const mentions = Array.isArray(rec.mentions)
    ? rec.mentions.filter((m): m is string => typeof m === "string" && m.trim().length > 0)
    : [];
  const requestId =
    typeof rec.requestId === "string" && rec.requestId.trim()
      ? rec.requestId.trim()
      : typeof rec.request_id === "string" && rec.request_id.trim()
        ? rec.request_id.trim()
        : null;

  return { seq, at, from, kind, body, mentions, requestId };
}

function normalizeSwarms(raw: unknown): SwarmSummary[] {
  let list: unknown[] = [];
  let rootPolicyRaw: unknown;
  if (Array.isArray(raw)) {
    list = raw;
  } else {
    const rec = asRecord(raw);
    if (rec) {
      rootPolicyRaw = rec.policy;
      if (Array.isArray(rec.swarms)) {
        list = rec.swarms;
      } else if (Array.isArray(rec.boards)) {
        list = rec.boards;
      } else if (Array.isArray(rec.items)) {
        list = rec.items;
      } else if (
        typeof rec.id === "string" ||
        typeof rec.boardId === "string" ||
        typeof rec.swarm_id === "string"
      ) {
        list = [rec];
      }
    }
  }

  const out: SwarmSummary[] = [];
  for (const item of list) {
    const rec = asRecord(item);
    if (!rec) continue;
    const nestedBoard = asRecord(rec.board);
    const id =
      typeof rec.id === "string" && rec.id.trim()
        ? rec.id.trim()
        : typeof rec.boardId === "string" && rec.boardId.trim()
          ? rec.boardId.trim()
          : typeof rec.swarm_id === "string" && rec.swarm_id.trim()
            ? rec.swarm_id.trim()
            : nestedBoard &&
                typeof nestedBoard.id === "string" &&
                nestedBoard.id.trim()
              ? nestedBoard.id.trim()
              : "";
    if (!id) continue;

    const policy = normalizePolicy(
      rec.policy ?? nestedBoard?.policy ?? rootPolicyRaw
    );
    const rawStatus = nestedBoard?.status ?? rec.status;
    const status: SwarmStatus =
      rawStatus === "paused" || rawStatus === "completed" ? rawStatus : "active";
    const goal =
      typeof nestedBoard?.goal === "string"
        ? nestedBoard.goal
        : typeof rec.goal === "string"
          ? rec.goal
          : "";

    const rawMembers = Array.isArray(nestedBoard?.members)
      ? nestedBoard.members
      : Array.isArray(rec.members)
        ? rec.members
        : [];
    const members = rawMembers
      .map((m) => normalizeMember(m, policy))
      .filter((m): m is SwarmMember => m !== null);

    const rawPosts = Array.isArray(nestedBoard?.posts)
      ? nestedBoard.posts
      : Array.isArray(rec.posts)
        ? rec.posts
        : [];
    const posts = mergePosts(
      [],
      rawPosts
        .map((p) => normalizePost(p))
        .filter((p): p is BoardPost => p !== null)
    );

    const rawModels = Array.isArray(rec.availableModels)
      ? rec.availableModels
      : Array.isArray(rec.available_models)
        ? rec.available_models
        : Array.isArray(nestedBoard?.availableModels)
          ? nestedBoard.availableModels
          : [];
    const availableModels = rawModels.filter(
      (m): m is string => typeof m === "string" && m.trim().length > 0
    );

    out.push({
      id,
      goal,
      status,
      members,
      posts,
      policy,
      availableModels,
    });
  }
  return out;
}

/**
 * Merges incoming posts into existing posts while maintaining strict monotonic
 * ascending `#seq` ordering and deduplicating by both `seq` and `requestId`.
 */
export function mergePosts(existing: BoardPost[], incoming: BoardPost[]): BoardPost[] {
  if (incoming.length === 0) return existing;
  const bySeq = new Map<number, BoardPost>();
  const seqByRequestId = new Map<string, number>();

  for (const post of existing) {
    bySeq.set(post.seq, post);
    if (post.requestId) {
      seqByRequestId.set(post.requestId, post.seq);
    }
  }

  for (const post of incoming) {
    if (post.requestId) {
      const priorSeq = seqByRequestId.get(post.requestId);
      if (priorSeq !== undefined && priorSeq !== post.seq) {
        // Prefer canonical lower seq for identical idempotency key.
        continue;
      }
      seqByRequestId.set(post.requestId, post.seq);
    }
    bySeq.set(post.seq, post);
  }

  return Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
}

function mergeMemberPatch(
  existing: SwarmMember[],
  patchRaw: Record<string, unknown>,
  policy: PolicyConfig
): SwarmMember[] {
  const name =
    typeof patchRaw.name === "string" && patchRaw.name.trim()
      ? patchRaw.name.trim()
      : "";
  if (!name) return existing;

  const idx = existing.findIndex((m) => m.name === name);
  if (idx === -1) {
    const full = normalizeMember(patchRaw, policy);
    return full ? [...existing, full] : existing;
  }

  const prev = existing[idx];
  const nextBudget = patchRaw.budget
    ? normalizeBudget(patchRaw.budget, policy, prev.budget)
    : prev.budget;

  const updated: SwarmMember = {
    ...prev,
    roleId:
      typeof patchRaw.roleId === "string" && patchRaw.roleId.trim()
        ? patchRaw.roleId.trim()
        : prev.roleId,
    roleTitle:
      typeof patchRaw.roleTitle === "string" && patchRaw.roleTitle.trim()
        ? patchRaw.roleTitle.trim()
        : prev.roleTitle,
    roleSource:
      typeof patchRaw.roleSource === "string" && patchRaw.roleSource.trim()
        ? patchRaw.roleSource.trim()
        : prev.roleSource,
    conversation:
      patchRaw.conversation === null
        ? null
        : typeof patchRaw.conversation === "string"
          ? patchRaw.conversation
          : prev.conversation,
    workspaceMode: isValidWorkspaceMode(patchRaw.workspaceMode)
      ? patchRaw.workspaceMode
      : prev.workspaceMode,
    worktreePath:
      patchRaw.worktreePath === null
        ? null
        : typeof patchRaw.worktreePath === "string"
          ? patchRaw.worktreePath
          : prev.worktreePath,
    model:
      patchRaw.model === null
        ? null
        : typeof patchRaw.model === "string"
          ? patchRaw.model
          : prev.model,
    budget: nextBudget,
    tokensUsed:
      typeof patchRaw.tokensUsed === "number" &&
      Number.isFinite(patchRaw.tokensUsed) &&
      patchRaw.tokensUsed >= 0
        ? Math.trunc(patchRaw.tokensUsed)
        : prev.tokensUsed,
    paused:
      typeof patchRaw.paused === "boolean" ? patchRaw.paused : prev.paused,
    fallbackActive:
      typeof patchRaw.fallbackActive === "boolean"
        ? patchRaw.fallbackActive
        : prev.fallbackActive,
    archived:
      typeof patchRaw.archived === "boolean" ? patchRaw.archived : prev.archived,
  };

  const copy = existing.slice();
  copy[idx] = updated;
  return copy;
}

/**
 * Pure React text rendering for board post bodies with XSS-safe `@mention`
 * highlighting using React text nodes only (zero raw HTML injection) and exact
 * backend case-sensitive boundary matching.
 */
export function renderSafePostBody(body: string, agentFor?: (handle: string) => SwarmMember | undefined, openAgent?: (handle: string) => void): ReactNode[] {
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let keyIdx = 0;
  for (const span of scanMentionSpans(body)) {
    if (span.start > lastIndex) nodes.push(body.slice(lastIndex, span.start));
    const agent = agentFor?.(span.handle);
    nodes.push(
      <mark key={`m-${keyIdx++}`} className="board-mention">
        {agent && openAgent ? <button type="button" className="agent-link" title={"View @"+span.handle}
          onClick={()=>openAgent(span.handle)}>{agentLabel(agent)}</button> : span.token}
      </mark>
    );
    lastIndex = span.end;
  }

  if (lastIndex < body.length) nodes.push(body.slice(lastIndex));
  return nodes;
}

function ChatBody({ body, compact, renderText }: {
  body: string;
  compact: boolean;
  renderText: (text: string) => ReactNode;
}) {
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  // Bound both lists and long paragraphs without leaving clipped links in the tab order.
  const intro = compact ? Array.from(body.split("\n", 8).join("\n")).slice(0, 420).join("") : body;
  const truncated = intro.length < body.trimEnd().length;
  const excerpt = truncated && /\S/.test(body[intro.length]) ? intro.replace(/\s+\S{1,40}$/u, "") : intro;
  const preview = truncated && !expanded ? excerpt.trimEnd() + "…" : body;
  return <>
    <ChatMarkdown body={preview} id={id} renderText={renderText} />
    {truncated && <button type="button" className="plan-link reply-toggle" aria-controls={id}
      aria-expanded={expanded} onClick={event => {
        const button = event.currentTarget;
        setExpanded(!expanded);
        if (expanded) requestAnimationFrame(() => button.scrollIntoView?.({ block: "nearest" }));
      }}>{expanded ? "Show less" : "Show more"}<Icon name="down" /></button>}
  </>;
}

function rosterIdentity(member: SwarmMember) {
  const label = agentLabel(member);
  return { label, subtitle: label.startsWith("@") ? member.roleTitle : "Dynamic · @" + member.name };
}

function getProviderFromModel(model: string): string {
  const slashIdx = model.indexOf("/");
  if (slashIdx <= 0) return "";
  return model.slice(0, slashIdx).toLowerCase();
}

function isMeteredModel(model: string, policy: PolicyConfig, member?: SwarmMember): boolean {
  const provider = getProviderFromModel(model);
  if (!provider) return false;
  const allowed = member?.budget.allowedProviders.length
    ? member.budget.allowedProviders
    : policy.allowedProviders;
  if (policy.meteredProviders.some((p) => p.toLowerCase() === provider)) {
    return true;
  }
  if (allowed.length > 0 && !allowed.some((p) => p.toLowerCase() === provider)) {
    return true;
  }
  return false;
}

function roleColorClass(roleId: string): string {
  const normalized = roleId.toLowerCase();
  if (normalized === "coordinator") return "role-coordinator";
  if (normalized.includes("prd") || normalized.includes("lead")) {
    return "role-teal";
  }
  if (normalized.includes("impl") || normalized.includes("build")) {
    return "role-amber";
  }
  if (normalized.includes("verif") || normalized.includes("review")) {
    return "role-cobalt";
  }
  if (normalized.includes("mon") || normalized.includes("audit")) {
    return "role-red";
  }
  return "role-teal";
}

function postKindStamp(kind: BoardPostKind): { className: string; label: string } {
  switch (kind) {
    case "brief":
      return { className: "stamp", label: "BRIEF" };
    case "decision":
      return { className: "stamp stamp-cobalt", label: "DECISION" };
    case "review":
      return { className: "stamp stamp-red", label: "REVIEW" };
    case "budget":
      return { className: "stamp stamp-amber", label: "BUDGET" };
    case "system":
      return { className: "stamp stamp-muted", label: "SYSTEM" };
    case "message":
    default:
      return { className: "stamp stamp-muted", label: "MESSAGE" };
  }
}

function Avatar({ name, role }: { name: string; role?: string }) {
  const initials = name.replace(/^@/, "").split(/[-_ ]/).map((part) => part[0]).join("").slice(0, 2);
  return <span aria-hidden="true" className={`chat-avatar ${role ? roleColorClass(role) : ""}`}>{initials.toUpperCase()}</span>;
}

function formatPostTime(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  const date = new Date(ms);
  return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function formatTokens(n: number): string {
  return Math.max(0, Math.trunc(n)).toLocaleString("en-US");
}

function syncDialogOpen(dialog: HTMLDialogElement | null, open: boolean): void {
  if (!dialog) return;
  if (open) {
    if (!dialog.open) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }
  } else if (dialog.open) {
    if (typeof dialog.close === "function") {
      dialog.close();
    } else {
      dialog.removeAttribute("open");
    }
  }
}

interface ParsedSseEvent {
  id?: string;
  event: string;
  data: string;
}

function parseSseBlock(block: string): ParsedSseEvent | null {
  let id: string | undefined;
  let event = "message";
  const dataLines: string[] = [];

  for (const rawLine of block.split(/\r?\n/)) {
    if (!rawLine || rawLine.startsWith(":")) continue;
    const colon = rawLine.indexOf(":");
    const field = colon === -1 ? rawLine : rawLine.slice(0, colon);
    let value = colon === -1 ? "" : rawLine.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);

    if (field === "id") {
      id = value;
    } else if (field === "event") {
      event = value || "message";
    } else if (field === "data") {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0) return null;
  return { id, event, data: dataLines.join("\n") };
}

export function SwarmBoard({
  context,
  visible = true,
  api: apiProp,
  bench: benchProp,
  notify: notifyProp,
  fetchImpl,
  onOpenConversation,
  onBridgeMessage,
  runtimeOrigin: runtimeOriginProp,
  availableModels: availableModelsProp,
  windowSize = 80,
  reconnectBaseMs = 1000,
  reconnectMaxMs = 16000,
  batchWindowMs = 16,
}: SwarmBoardProps) {
  const baseApiClient = apiProp ?? context?.api ?? defaultApi;
  const principal = context?.session?.principal;
  const parentBench = context?.activeBenchId ?? null;
  const invitations=context?.benches?.channel_invites??[];
  const incoming=invitations.filter(item=>!item.outgoing && Date.parse(item.expires_at) > Date.now());
  const [invitationId, setInvitationId] = useState(() => {
    const saved = lastLocation(principal);
    if (saved.bench !== parentBench) return "";
    return incoming.find(item => invitationKey(item) === saved.invitation)?.invite_id ?? "";
  });
  const invited=incoming.find(item=>item.invite_id===invitationId);
  const scopedBenchId = invited?.sandbox_id ?? parentBench;
  const invitedChannel=invited?.channel_id;
  const channelKey = !invited && principal ? channelKeyFor(principal, parentBench) : null;
  const [inviteEditor, setInviteEditor] = useState<ChannelInvite | "new">();
  const canPost = !invited || invited.channel_access !== "read";
  const canBring = !invited || (invited.channel_access ?? "agents") === "agents";
  useEffect(() => {
    if (invitationId && !invited) setInvitationId("");
  }, [invitationId, invited]);
  const boardScope = useMemo(() => ({
    api: scopedBenchId ? baseApiClient.forBench(scopedBenchId) : baseApiClient,
    invitedChannel,
  }), [baseApiClient, scopedBenchId, invitedChannel]);
  const apiClient = boardScope.api;
  const bench = benchProp ?? context?.bench ?? null;
  const notify = notifyProp ?? context?.notify;
  const resolvedRuntimeOrigin = parseOrigin(
    runtimeOriginProp ?? bench?.runtime?.ui?.embed_url
  );
  const sseFetch: typeof fetch = fetchImpl ?? defaultSseFetch;

  // Core swarm state
  const channelNavigation = useContext(ChannelNavigation);
  const navigation = channelNavigation?.target;
  const projectPanel = useRef<{ draft: (source:number)=>void }>(null);
  const [catalog, setCatalog] = useState<string[]>([]);
  const [channelProjects, setChannelProjects] = useState(false);
  const [projectUpdate, setProjectUpdate] = useState(0);
  const [projectState, setProjectState] = useState<ProjectState>();
  const [agentChat, setAgentChat] = useState(false);
  const [viewerId, setViewerId] = useState("");
  const [joinError, setJoinError] = useState<string | null>(null);
  const [profileName, setProfileName] = useState("");
  const profileDialog = useRef<HTMLDialogElement>(null);
  const [profiles, setProfiles] = useState<Array<{ channel: string; member: SwarmMember }>>([]);
  const [profileIndex, setProfileIndex] = useState("");
  const profile = profileIndex === "" ? undefined : profiles[Number(profileIndex)]?.member;
  const [specialty, setSpecialty] = useState("");
  const channelDialog = useRef<HTMLDialogElement>(null);
  const [creatingChannel, setCreatingChannel] = useState(false);
  const [parentDirectory, setParentDirectory] = useState<string>();
  const [channelError, setChannelError] = useState("");
  const [localModels, setLocalModels] = useState<string[]>([]);
  const [sidePanel, setSidePanel] = useState<"state" | "roster" | null>(null);
  const [swarms, setSwarms] = useState<SwarmSummary[]>([]);
  const [loadedScope, setLoadedScope] = useState<typeof boardScope | null>(null);
  const swarmsApiClient = loadedScope === boardScope ? apiClient : null;
  const [selectedSwarmId, setSelectedSwarmId] = useState<string | null>(null);
  const [loadingSwarms, setLoadingSwarms] = useState(true);
  const [swarmError, setSwarmError] = useState<{ status: number; message: string } | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  // Active swarm live state
  const [posts, setPosts] = useState<BoardPost[]>([]);
  const [members, setMembers] = useState<SwarmMember[]>([]);
  const [goal, setGoal] = useState("");
  const [swarmStatus, setSwarmStatus] = useState<SwarmStatus>("active");
  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY);
  // One preference per bench, independent of the selected channel.
  const [ownerBudgets, setOwnerBudgets] = useState<boolean>();
  const [savingOwnerBudgets, setSavingOwnerBudgets] = useState(false);
  const [ownerBudgetError, setOwnerBudgetError] = useState("");
  const budgetRequest = useRef<AbortController | null>(null);
  const [responders, setResponders] = useState<string[]>([]);
  const [sseState, setSseState] = useState<SseState>("offline");
  const [sseBanner, setSseBanner] = useState<string | null>(null);

  // Mobile pane navigation & state-panel summary badge
  const [mobilePane, setMobilePane] = useState<MobilePane>("board");
  const [stateSummary, setStateSummary] = useState({ prdCount: 0, conflictCount: 0 });

  // Board filter & windowed view
  const [filterKind, setFilterKind] = useState<BoardFilterKind>("all");
  const [moreOpen, setMoreOpen] = useState(false);
  const [clearedThrough, setClearedThrough] = useState(0);
  const [visibleLimit, setVisibleLimit] = useState(windowSize);
  const moreWrapRef = useRef<HTMLDivElement | null>(null);
  const moreButtonRef = useRef<HTMLButtonElement | null>(null);
  const filterTabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const mobileTabRefs = useRef<Record<MobilePane, HTMLButtonElement | null>>({
    state: null,
    board: null,
    roster: null,
  });

  const managed = !!context?.benches?.chat_resume;
  const account = useAccountChat(baseApiClient, principal,
    managed && parentBench && scopedBenchId && selectedSwarmId && swarmsApiClient &&
      swarms.some(board => board.id === selectedSwarmId) ? {
        parent: parentBench, bench: scopedBenchId, channel: selectedSwarmId, invitation: invited?.invite_id,
      } : undefined);
  const local = useChatDraft(managed ? undefined : principal, scopedBenchId, selectedSwarmId);
  const composer = account ?? local;
  const restoring = managed && (!account || account.status === "loading");
  // Refresh can interrupt the POST after the server has already accepted it.
  useEffect(() => {
    if (composer.requestId && posts.some(post => post.requestId === composer.requestId)) {
      composer.confirmed(composer.requestId);
    }
  }, [composer, posts]);
  const { text: draft, kind: postKind, edit: setDraft } = composer;
  const [submittingPost, setSubmittingPost] = useState(false);
  const [composerError, setComposerError] = useState<string | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  // Commands and mentions share a keyboard-accessible suggestion list.
  const suggestionListId = useId();
  const [commandsOpen, setCommandsOpen] = useState(false);
  const [mentionQuery, setMentionQuery] = useState<string | null>(null);
  const [mentionStartIndex, setMentionStartIndex] = useState<number>(-1);
  const [suggestionIndex, setSuggestionIndex] = useState(0);

  // Scoped per-bot pending/error/metered state using Map (avoids prototype collisions like "constructor")
  const [pendingByBot, setPendingByBot] = useState<Map<string, string>>(
    () => new Map()
  );
  const [botErrorByName, setBotErrorByName] = useState<Map<string, string>>(
    () => new Map()
  );
  const [pendingMeteredModel, setPendingMeteredModel] = useState<
    Map<string, string>
  >(() => new Map());

  // Archived disclosure & confirm dialog
  const [archivedOpen, setArchivedOpen] = useState(false);
  const [archiveTarget, setArchiveTarget] = useState<SwarmMember | null>(null);
  const archiveDialogRef = useRef<HTMLDialogElement | null>(null);
  const archiveTriggerRef = useRef<HTMLButtonElement | null>(null);
  const wasArchiveOpenRef = useRef(false);

  // Edit budget modal state
  const [budgetTarget, setBudgetTarget] = useState<SwarmMember | null>(null);
  const [layers, setLayers] = useState<PromptLayers | null>();
  useEffect(() => {
    setLayers(undefined);
    if (!agentChat || !budgetTarget || !selectedSwarmId) return;
    const controller = new AbortController();
    void apiClient.getSwarmBoard<{toolSizes?: Record<string, number>; promptLayers?: Record<string, PromptLayers>}>(selectedSwarmId, controller.signal)
      .then(result => {
        const preview = result.promptLayers?.[budgetTarget.name];
        if (!controller.signal.aborted) setLayers(preview ? { ...preview, toolSizes: result.toolSizes } : null);
      }).catch(() => { if (!controller.signal.aborted) setLayers(null); });
    return () => controller.abort();
  }, [budgetTarget, agentChat, selectedSwarmId, apiClient]);
  const [budgetMaxTokens, setBudgetMaxTokens] = useState("200000");
  const [budgetOnLimit, setBudgetOnLimit] = useState<BudgetLimitAction>("pause");
  const [budgetForceResume, setBudgetForceResume] = useState(false);
  const [budgetSubmitting, setBudgetSubmitting] = useState(false);
  const [budgetError, setBudgetError] = useState<string | null>(null);
  const budgetDialogRef = useRef<HTMLDialogElement | null>(null);
  const budgetTriggerRef = useRef<HTMLButtonElement | null>(null);
  const wasBudgetOpenRef = useRef(false);

  // Hire modal state
  const [hireOpen, setHireOpen] = useState(false);
  const [hireName, setHireName] = useState("");
  const [hireRoleId, setHireRoleId] = useState("implementer");
  const [hireWorkspaceMode, setHireWorkspaceMode] = useState<WorkspaceMode>("branch");
  const [hireModel, setHireModel] = useState(DEFAULT_POLICY.defaultModel);
  const [hireMaxTokens, setHireMaxTokens] = useState("200000");
  const [hireOnLimit, setHireOnLimit] = useState<BudgetLimitAction>("pause");
  const [hireMeteredOptIn, setHireMeteredOptIn] = useState(false);
  const [hireSubmitting, setHireSubmitting] = useState(false);
  const [hireError, setHireError] = useState<string | null>(null);
  const hireRequestIdRef = useRef<string | null>(null);
  const hireDialogRef = useRef<HTMLDialogElement | null>(null);
  const hireTriggerRef = useRef<HTMLButtonElement | null>(null);
  const wasHireOpenRef = useRef(false);

  // Replay export state
  const [exportingReplay, setExportingReplay] = useState(false);

  // Batched SSE refs — split post seq (?since=) from SSE event id (Last-Event-ID)
  const lastPostSeqRef = useRef(0);
  const lastEventIdRef = useRef<string | null>(null);
  const pendingSseEventsRef = useRef<ParsedSseEvent[]>([]);
  const flushTimerRef = useRef<number | null>(null);
  const policyRef = useRef<PolicyConfig>(policy);
  policyRef.current = policy;
  const activeSwarmIdRef = useRef<string | null>(selectedSwarmId);
  activeSwarmIdRef.current = selectedSwarmId;
  const selectionGenRef = useRef(0);
  const postOpSeqRef = useRef(0);
  const windowSizeRef = useRef(windowSize);
  windowSizeRef.current = windowSize;

  const hireTitleId = useId();
  const archiveTitleId = useId();
  const budgetTitleId = useId();

  // Clear prior bench's swarm list, selection, and SSE cursors immediately when
  // apiClient (activeBenchId) changes so SSE never connects with a stale swarm ID or ?since=.
  useEffect(() => {
    setSwarms([]);
    setOwnerBudgets(undefined);
    setOwnerBudgetError("");
    setSavingOwnerBudgets(false);
    setInviteEditor(undefined);
    setResponders([]);
    setAgentChat(false);
    setViewerId("");
    setProfiles([]);
    setProfileIndex("");
    setChannelError("");
    syncDialogOpen(channelDialog.current, false);
    setLocalModels([]);
    setLoadedScope(null);
    setSelectedSwarmId(null);
    setPosts([]);
    setMembers([]);
    setGoal("");
    setSwarmStatus("active");
    setPolicy(DEFAULT_POLICY);
    lastPostSeqRef.current = 0;
    lastEventIdRef.current = null;
    return () => budgetRequest.current?.abort();
  }, [boardScope]);

  // Load swarm list
  useEffect(() => {
    const controller = new AbortController();
    setLoadingSwarms(true);
    setSwarmError(null);

    void (invitedChannel ? apiClient.getSwarmBoard<unknown>(invitedChannel, controller.signal) :
      apiClient.listSwarms<unknown>(controller.signal))
      .then((raw) => {
        if (controller.signal.aborted) return;
        const list = normalizeSwarms(raw).filter(board=>!invitedChannel || board.id===invitedChannel);
        if (invitedChannel && !list.length) {
          setInvitationId("");
          return;
        }
        const info = asRecord(raw);
        const enabled = asRecord(info?.policy)?.ownerTokenBudgetsEnabled;
        setOwnerBudgets(typeof enabled === "boolean" ? enabled : undefined);
        setAgentChat(info?.agentChat === true);
        setChannelProjects(info?.channelProjects === true);
        setCatalog(Array.isArray(info?.workTools) ? info.workTools.filter((id): id is string => typeof id === "string") : []);
        setViewerId(typeof info?.viewerId === "string" ? info.viewerId : "");
        setSwarms(list);
        setLoadedScope(boardScope);
        let saved: string | null = null;
        if (channelKey && info?.agentChat === true) {
          saved = channelHint(channelKey);
        }
        setSelectedSwarmId((prev) => {
          if (prev && list.some((s) => s.id === prev)) return prev;
          return list.find(s => s.id === saved)?.id ?? list[0]?.id ?? null;
        });
      })
      .catch((err) => {
        if (isAbortError(err) || controller.signal.aborted) return;
        if (invitedChannel && err instanceof ApiError && [403, 404].includes(err.status)) {
          setInvitationId("");
          return;
        }
        if (err instanceof ApiError) {
          setSwarmError({ status: err.status, message: err.userMessage });
        } else {
          setSwarmError({
            status: 503,
            message:
              "Unable to reach the swarm service right now. Retry in a moment.",
          });
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingSwarms(false);
        }
      });

    return () => controller.abort();
  }, [apiClient, boardScope, channelKey, invitedChannel, reloadTick]);

  const activeSwarm = useMemo(
    () =>
      swarmsApiClient === apiClient
        ? (swarms.find((s) => s.id === selectedSwarmId) ?? null)
        : null,
    [swarms, swarmsApiClient, apiClient, selectedSwarmId]
  );

  useEffect(() => {
    if (!agentChat || !activeSwarm) return;
    rememberBench(principal, parentBench, invited);
    if (channelKey) {
      rememberChannel(channelKey, activeSwarm.id);
    }
  }, [activeSwarm, agentChat, channelKey, principal, parentBench, invited]);

  // Reset swarm-scoped transient UI state whenever apiClient (bench) or selectedSwarmId changes
  useEffect(() => {
    selectionGenRef.current += 1;
    setProjectState(undefined);
    setClearedThrough(0);
    setCommandsOpen(false);
    setInviteEditor(undefined);
    setResponders([]);
    setSubmittingPost(false);
    setComposerError(null);
    setMentionQuery(null);
    setMentionStartIndex(-1);
    setSuggestionIndex(0);
    setPendingByBot(new Map());
    setBotErrorByName(new Map());
    setPendingMeteredModel(new Map());
    setArchiveTarget(null);
    setArchivedOpen(false);
    setBudgetTarget(null);
    setBudgetSubmitting(false);
    setBudgetError(null);
    setHireOpen(false);
    setHireSubmitting(false);
    setHireError(null);
    hireRequestIdRef.current = null;
    setFilterKind("all");
    setMoreOpen(false);
    setSseBanner(null);
    setVisibleLimit(windowSizeRef.current);
  }, [apiClient, selectedSwarmId]);

  // Update visible post window when windowSize prop changes without clearing drafts or pending state
  useEffect(() => {
    setVisibleLimit(windowSize);
  }, [windowSize]);

  // Seed board & roster data when the active swarm record loads or switches
  useEffect(() => {
    if (!activeSwarm) {
      setPosts([]);
      setMembers([]);
      setGoal("");
      setSwarmStatus("active");
      setPolicy(DEFAULT_POLICY);
      lastPostSeqRef.current = 0;
      lastEventIdRef.current = null;
      return;
    }

    setPosts(activeSwarm.posts);
    setMembers(activeSwarm.members);
    setGoal(activeSwarm.goal);
    setSwarmStatus(activeSwarm.status);
    setPolicy(activeSwarm.policy);
    setHireModel(activeSwarm.policy.defaultModel);
    setHireMaxTokens(String(activeSwarm.policy.defaultMaxTokens ?? 200000));
    setHireOnLimit(activeSwarm.policy.defaultOnLimit);

    const maxSeq = activeSwarm.posts.reduce((acc, p) => Math.max(acc, p.seq), 0);
    lastPostSeqRef.current = maxSeq;
    lastEventIdRef.current = maxSeq > 0 ? String(maxSeq) : null;
  }, [activeSwarm]);

  // Keep BoardPost.seq (?since=) strictly separate from Last-Event-ID so
  // non-post events (e.g. id: 100 / event: member.updated) advance Last-Event-ID
  // without ever skipping unreceived BoardPost sequence numbers.
  const advanceSseCursor = useCallback((evtId?: string, postSeq?: number) => {
    if (
      typeof postSeq === "number" &&
      Number.isFinite(postSeq) &&
      postSeq > lastPostSeqRef.current
    ) {
      lastPostSeqRef.current = Math.trunc(postSeq);
    }
    const cleanId = evtId?.trim();
    if (cleanId) {
      lastEventIdRef.current = cleanId;
      return;
    }
    if (
      typeof postSeq === "number" &&
      Number.isFinite(postSeq) &&
      lastEventIdRef.current === null
    ) {
      lastEventIdRef.current = String(Math.trunc(postSeq));
    }
  }, []);

  // Apply batched SSE frames into React state in a single pass, preserving arrival order
  const flushQueuedSseEvents = useCallback(() => {
    flushTimerRef.current = null;
    const queued = pendingSseEventsRef.current;
    if (queued.length === 0) return;
    pendingSseEventsRef.current = [];

    type RosterOp =
      | { kind: "snapshot"; members: SwarmMember[] }
      | { kind: "patch"; patch: Record<string, unknown>; policy: PolicyConfig };

    const incomingPosts: BoardPost[] = [];
    const rosterOps: RosterOp[] = [];
    let nextGoal: string | null = null;
    let nextStatus: SwarmStatus | null = null;
    let nextPolicy: PolicyConfig | null = null;
    let effectivePolicy = policyRef.current;

    for (const evt of queued) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(evt.data);
      } catch {
        // Malformed/truncated JSON: discard without advancing SSE cursor.
        continue;
      }

      const rec = asRecord(parsed);
      const evtType = evt.event.toLowerCase();

      if (evtType === "policy.updated" || evtType === "board.snapshot" || evtType === "snapshot") {
        const enabled = asRecord(rec?.policy)?.ownerTokenBudgetsEnabled;
        if (typeof enabled === "boolean") setOwnerBudgets(enabled);
      }
      if (evtType === "project.changed") {
        setProjectUpdate(update => update + 1);
        continue;
      }
      if (evtType === "agent.activity" && Array.isArray(rec?.responders)) {
        setResponders(rec.responders.filter((name): name is string => typeof name === "string"));
        continue;
      }
      if (evtType === "board.snapshot" || evtType === "snapshot") {
        if (!rec) continue;
        let acceptedAny = false;
        let maxAcceptedSeq: number | undefined;
        if (rec.policy) {
          effectivePolicy = normalizePolicy(rec.policy);
          nextPolicy = effectivePolicy;
          acceptedAny = true;
        }
        if (typeof rec.goal === "string") {
          nextGoal = rec.goal;
          acceptedAny = true;
        }
        if (rec.status === "active" || rec.status === "paused" || rec.status === "completed") {
          nextStatus = rec.status;
          acceptedAny = true;
        }
        if (Array.isArray(rec.members)) {
          const snapshotMembers = rec.members
            .map((m) => normalizeMember(m, effectivePolicy))
            .filter((m): m is SwarmMember => m !== null);
          rosterOps.length = 0;
          rosterOps.push({ kind: "snapshot", members: snapshotMembers });
          acceptedAny = true;
        }
        if (Array.isArray(rec.posts)) {
          for (const p of rec.posts) {
            const np = normalizePost(p);
            if (np) {
              incomingPosts.push(np);
              maxAcceptedSeq =
                maxAcceptedSeq === undefined ? np.seq : Math.max(maxAcceptedSeq, np.seq);
              acceptedAny = true;
            }
          }
        }
        if (acceptedAny) {
          advanceSseCursor(evt.id, maxAcceptedSeq);
        }
        continue;
      }

      if (
        evtType === "member.update" ||
        evtType === "member.updated" ||
        evtType === "member.budget" ||
        evtType === "member.budget_limit" ||
        evtType === "member" ||
        evtType === "budget"
      ) {
        if (!rec) continue;
        let accepted = false;
        let acceptedSeq: number | undefined;

        const innerMember = asRecord(rec.member);
        if (innerMember && typeof innerMember.name === "string" && innerMember.name.trim()) {
          rosterOps.push({ kind: "patch", patch: innerMember, policy: effectivePolicy });
          accepted = true;
        } else if (typeof rec.name === "string" && rec.name.trim()) {
          rosterOps.push({ kind: "patch", patch: rec, policy: effectivePolicy });
          accepted = true;
        }
        const innerPost = asRecord(rec.post) ?? asRecord(rec.alertPost);
        if (innerPost) {
          const np = normalizePost(innerPost);
          if (np) {
            incomingPosts.push(np);
            acceptedSeq = np.seq;
            accepted = true;
          }
        }
        if (accepted) {
          advanceSseCursor(evt.id, acceptedSeq);
        }
        continue;
      }

      if (evtType === "policy.updated" && rec) {
        const patched = applyPolicyPatch(
          asRecord(rec.policy) ?? rec,
          effectivePolicy
        );
        if (patched) {
          effectivePolicy = patched;
          nextPolicy = effectivePolicy;
          advanceSseCursor(evt.id);
        }
        continue;
      }

      if (evtType === "members.snapshot" || evtType === "members") {
        const list = Array.isArray(parsed)
          ? parsed
          : rec && Array.isArray(rec.members)
            ? rec.members
            : null;
        if (list) {
          const snapshotMembers = list
            .map((m) => normalizeMember(m, effectivePolicy))
            .filter((m): m is SwarmMember => m !== null);
          // Clear earlier member patches so an older patch in the same batch cannot overwrite this snapshot.
          rosterOps.length = 0;
          rosterOps.push({ kind: "snapshot", members: snapshotMembers });
          advanceSseCursor(evt.id);
        }
        continue;
      }

      if ((evtType === "swarm.status" || evtType === "board.updated") && rec) {
        const boardRec = asRecord(rec.board) ?? rec;
        let accepted = false;
        if (
          boardRec.status === "active" ||
          boardRec.status === "paused" ||
          boardRec.status === "completed"
        ) {
          nextStatus = boardRec.status;
          accepted = true;
        }
        if (typeof boardRec.goal === "string") {
          nextGoal = boardRec.goal;
          accepted = true;
        }
        if (accepted) {
          advanceSseCursor(evt.id);
        }
        continue;
      }

      // Default: board.post / post / message
      const candidate = rec && asRecord(rec.post) ? rec.post : parsed;
      const post = normalizePost(candidate);
      let accepted = false;
      if (post) {
        incomingPosts.push(post);
        accepted = true;
      }
      if (rec && asRecord(rec.member)) {
        const memberPatch = rec.member as Record<string, unknown>;
        if (typeof memberPatch.name === "string" && memberPatch.name.trim()) {
          rosterOps.push({ kind: "patch", patch: memberPatch, policy: effectivePolicy });
          accepted = true;
        }
      }
      if (accepted) {
        advanceSseCursor(evt.id, post?.seq);
      }
    }

    if (nextPolicy) setPolicy(nextPolicy);
    if (nextGoal !== null) setGoal(nextGoal);
    if (nextStatus !== null) setSwarmStatus(nextStatus);
    if (incomingPosts.length > 0) {
      setPosts((prev) => mergePosts(prev, incomingPosts));
    }
    if (rosterOps.length > 0) {
      setMembers((prev) =>
        rosterOps.reduce((acc, op) => {
          if (op.kind === "snapshot") {
            return op.members;
          }
          return mergeMemberPatch(acc, op.patch, op.policy);
        }, prev)
      );
    }
  }, [advanceSseCursor]);

  const enqueueSseEvent = useCallback(
    (evt: ParsedSseEvent) => {
      pendingSseEventsRef.current.push(evt);
      if (flushTimerRef.current === null) {
        flushTimerRef.current = window.setTimeout(
          flushQueuedSseEvents,
          batchWindowMs
        );
      }
    },
    [batchWindowMs, flushQueuedSseEvents]
  );

  // Live SSE subscription with Last-Event-ID + since resumption, exponential backoff, and clean abort on unmount
  useEffect(() => {
    if (!selectedSwarmId || swarmsApiClient !== apiClient) {
      setSseState("offline");
      setSseBanner(null);
      return;
    }

    let disposed = false;
    let activeController: AbortController | null = null;
    let reconnectTimer: number | null = null;
    let attempt = 0;

    const scheduleReconnect = (message?: string) => {
      if (disposed) return;
      attempt += 1;
      const delay = Math.min(
        reconnectMaxMs,
        reconnectBaseMs * Math.pow(2, attempt - 1)
      );
      setResponders([]);
      setSseState("reconnecting");
      setSseBanner(
        message ??
          `Live board stream interrupted. Reconnecting in ${Math.max(1, Math.round(delay / 1000))}s…`
      );
      reconnectTimer = window.setTimeout(() => {
        if (!disposed) {
          void connect();
        }
      }, delay);
    };

    const connect = async () => {
      if (disposed) return;
      activeController = new AbortController();
      const { signal } = activeController;

      setSseState(attempt === 0 ? "connecting" : "reconnecting");

      const baseUrl = apiClient.swarmBoardEventsUrl(selectedSwarmId);
      const sinceSeq = lastPostSeqRef.current;
      const url =
        sinceSeq > 0
          ? `${baseUrl}${baseUrl.includes("?") ? "&" : "?"}since=${sinceSeq}`
          : baseUrl;

      const headers = new Headers({
        Accept: "text/event-stream",
        "Cache-Control": "no-cache",
      });
      const resumeId = lastEventIdRef.current ?? (sinceSeq > 0 ? String(sinceSeq) : null);
      if (resumeId) {
        headers.set("Last-Event-ID", resumeId);
      }

      let response: Response;
      try {
        response = await sseFetch(url, {
          method: "GET",
          headers,
          credentials: "same-origin",
          cache: "no-store",
          signal,
        });
      } catch (err) {
        if (disposed || signal.aborted || isAbortError(err)) return;
        scheduleReconnect();
        return;
      }

      if (disposed || signal.aborted) return;

      if (!response.ok) {
        let errCode = `http_${response.status}`;
        try {
          const parsed = (await response.json()) as { error?: unknown };
          if (typeof parsed.error === "string") errCode = parsed.error;
        } catch {
          // Ignore non-JSON body.
        }
        const msg = mapPlainLanguageError(response.status, errCode);
        if (response.status === 401 || response.status === 403) {
          if (disposed || signal.aborted) return;
          apiClient.handleAccessDenial(response.status, errCode);
          setInvitationId("");
          if (invitedChannel) void context?.refreshBench();
          setSelectedSwarmId(null);
          setSwarms([]);
          setSwarmError({ status: response.status, message: msg });
          setSseState("offline");
          setSseBanner(msg);
          return;
        }
        scheduleReconnect(msg);
        return;
      }

      setSseState("live");
      setSseBanner(null);

      let receivedBytes = false;
      try {
        if (response.body && typeof response.body.getReader === "function") {
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";

          while (!disposed && !signal.aborted) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0) {
              if (!receivedBytes) {
                receivedBytes = true;
                attempt = 0;
              }
              buffer += decoder.decode(value, { stream: true });
              const normalized = buffer.replace(/\r\n/g, "\n");
              const parts = normalized.split("\n\n");
              buffer = parts.pop() ?? "";
              for (const part of parts) {
                const parsed = parseSseBlock(part);
                if (parsed) {
                  enqueueSseEvent(parsed);
                }
              }
            }
          }
          // Discard any trailing incomplete SSE frame at EOF without advancing cursor.
          decoder.decode();
        } else {
          const fullText = (await response.text()).replace(/\r\n/g, "\n");
          if (fullText.length > 0) {
            receivedBytes = true;
            attempt = 0;
          }
          const parts = fullText.split("\n\n");
          // Drop trailing partial segment that lacked a blank-line event terminator.
          parts.pop();
          for (const part of parts) {
            const parsed = parseSseBlock(part);
            if (parsed) enqueueSseEvent(parsed);
          }
        }
      } catch (err) {
        if (disposed || signal.aborted || isAbortError(err)) return;
        scheduleReconnect();
        return;
      }

      if (!disposed && !signal.aborted) {
        if (flushTimerRef.current !== null) {
          window.clearTimeout(flushTimerRef.current);
          flushTimerRef.current = null;
        }
        flushQueuedSseEvents();
        scheduleReconnect();
      }
    };

    void connect();

    return () => {
      disposed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      pendingSseEventsRef.current = [];
      activeController?.abort();
    };
  }, [
    apiClient,
    swarmsApiClient,
    selectedSwarmId,
    sseFetch,
    enqueueSseEvent,
    flushQueuedSseEvents,
    reconnectBaseMs,
    reconnectMaxMs,
  ]);

  // Close More popover on outside click / Escape (restoring focus to trigger)
  useEffect(() => {
    if (!moreOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (
        moreWrapRef.current &&
        !moreWrapRef.current.contains(event.target as Node)
      ) {
        setMoreOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setMoreOpen(false);
        moreButtonRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [moreOpen]);

  // Sync native <dialog> modals and restore focus AFTER dialog.close() clears modal inertness
  useEffect(() => {
    const isOpen = archiveTarget !== null;
    syncDialogOpen(archiveDialogRef.current, isOpen);
    if (wasArchiveOpenRef.current && !isOpen) {
      if (archiveTriggerRef.current?.isConnected) {
        archiveTriggerRef.current.focus();
      }
    }
    wasArchiveOpenRef.current = isOpen;
  }, [archiveTarget]);

  useEffect(() => {
    const isOpen = budgetTarget !== null;
    syncDialogOpen(budgetDialogRef.current, isOpen);
    if (wasBudgetOpenRef.current && !isOpen) {
      if (budgetTriggerRef.current?.isConnected) {
        budgetTriggerRef.current.focus();
      }
    }
    wasBudgetOpenRef.current = isOpen;
  }, [budgetTarget]);

  useEffect(() => {
    syncDialogOpen(hireDialogRef.current, hireOpen);
    if (wasHireOpenRef.current && !hireOpen) {
      if (hireTriggerRef.current?.isConnected) {
        hireTriggerRef.current.focus();
      }
    }
    wasHireOpenRef.current = hireOpen;
  }, [hireOpen]);

  // Auto-expand textarea height
  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(200, Math.max(60, el.scrollHeight))}px`;
  }, [draft]);

  // Derived collections
  const activeMembers = useMemo(
    () => members.filter((m) => !m.archived),
    [members]
  );
  const archivedMembers = useMemo(
    () => members.filter((m) => m.archived),
    [members]
  );

  const memberRoleMap = useMemo(() => {
    const map = new Map<string, SwarmMember>();
    for (const m of members) {
      map.set(m.name, m);
    }
    return map;
  }, [members]);

  useEffect(() => {
    if (!agentChat || apiClient !== swarmsApiClient) return;
    const controller = new AbortController();
    apiClient.getMyCapabilities(controller.signal).then(({ available_models }) => {
      if (!controller.signal.aborted) setLocalModels(available_models
        .filter((name) => /^(anvil\/)?llm\.[a-z0-9._-]+$/i.test(name))
        .map((name) => name.startsWith("anvil/") ? name : "anvil/" + name));
    }).catch(() => {
      if (!controller.signal.aborted) notify?.("Couldn’t load additional model routes.", "error");
    });
    return () => controller.abort();
  }, [agentChat, apiClient, swarmsApiClient, notify]);

  const renderMessageText = useCallback((text: string, inLink = false) =>
    renderSafePostBody(text, name => memberRoleMap.get(name), inLink ? undefined : setProfileName), [memberRoleMap]);
  const viewedMember = memberRoleMap.get(profileName);
  useEffect(() => setProfileName(""), [apiClient,selectedSwarmId]);
  useEffect(() => syncDialogOpen(profileDialog.current, !!viewedMember), [viewedMember]);
  const username = context?.session?.username;
  const benchOwner = invited?.owner_username ?? [...(context?.benches?.owned ?? []), ...(context?.benches?.invited ?? [])]
    .find((item) => item.sandbox_id === scopedBenchId)?.owner_username ?? bench?.username ?? username;
  const canManage = (member: SwarmMember) => !agentChat || canBring &&
    (!member.conversation?.startsWith("project:") && (member.owner?.id ?? "bench") === viewerId);
  const ownerOf = (member: SwarmMember) => member.owner?.username ?? benchOwner ?? "channel";
  const unlimited = (owner: string, model: string | null) =>
    ownerBudgets === false && owner === "bench" &&
    (model ?? policy.defaultModel).startsWith("anvil/") && !policy.meteredProviders.includes("anvil");
  const budgetOff = (member: SwarmMember) =>
    unlimited(member.owner?.id ?? "bench", memberRoleMap.get(member.name)?.model ?? member.model);

  async function changeOwnerBudgets(enabled: boolean) {
    if (!selectedSwarmId || viewerId !== "bench" || savingOwnerBudgets) return;
    const controller = new AbortController();
    budgetRequest.current = controller;
    setSavingOwnerBudgets(true);
    setOwnerBudgetError("");
    try {
      const response = await apiClient.mutateSwarmMember<{ policy: { ownerTokenBudgetsEnabled: boolean } }>(
        selectedSwarmId, { action: "set_owner_budgets", enabled }, controller.signal,
      );
      if (response.policy?.ownerTokenBudgetsEnabled !== enabled) throw new Error("Budget setting not confirmed");
      if (!controller.signal.aborted) setOwnerBudgets(enabled);
    } catch (error) {
      if (!controller.signal.aborted) setOwnerBudgetError(error instanceof ApiError ? error.userMessage : "Couldn’t save token budgets. Try again.");
    } finally {
      if (!controller.signal.aborted) setSavingOwnerBudgets(false);
    }
  }
  const sharedCoordinator = activeMembers.find(member => member.roleId === "coordinator" && (member.owner?.id ?? "bench") === "bench");
  const guestLimit = sharedCoordinator?.budget.guestParticipationLimit ?? "direct";
  const personalCoordinator = activeMembers.find((member) => member.roleId === "coordinator" && canManage(member));
  const participants = new Set<string>();
  if (benchOwner) participants.add(benchOwner);
  if (username) participants.add(username);
  for (const member of activeMembers) participants.add(ownerOf(member));
  if (!agentChat) for (const post of posts) {
    const author = post.from.replace(/^@/, "");
    if (post.kind !== "system" && post.kind !== "budget" && !memberRoleMap.has(author)) {
      participants.add(author.startsWith("human:") && participants.has(author.slice(6)) ? author.slice(6) : author);
    }
  }
  const outgoing = invitations.filter(item => item.outgoing && item.sandbox_id === scopedBenchId && item.channel_id === selectedSwarmId);
  for (const grant of outgoing) participants.add(grant.recipient);
  const memberCount = participants.size + activeMembers.length;

  const accessVersion = viewerId === "bench" ? JSON.stringify([
    outgoing.map(item => [item.invite_id, item.channel_access]),
    Object.keys(context?.benches?.collaborators ?? {}),
  ]) : "";
  // Joining is an authenticated write. The server assigns the handle and owner.
  useEffect(() => {
    setJoinError(null);
    if (!canBring) { setHireOpen(false); return; }
    if (!agentChat || !viewerId || !selectedSwarmId || swarmsApiClient !== apiClient) return;
    const controller = new AbortController();
    apiClient.mutateSwarmMember<{ member: SwarmMember; members?: SwarmMember[] }>(
      selectedSwarmId, { action: "join" }, controller.signal,
    ).then(({ member, members }) => {
      if (!member?.name) throw new Error("Missing channel coordinator");
      if (!controller.signal.aborted) setMembers((prev) =>
        members ?? (prev.some((m) => m.name === member.name) ? prev : [...prev, member]));
    }).catch((error) => {
      if (!controller.signal.aborted) setJoinError(error instanceof ApiError ? error.userMessage : "Couldn’t join the channel.");
    });
    return () => controller.abort();
  }, [canBring, agentChat, viewerId, selectedSwarmId, swarmsApiClient, apiClient, accessVersion]);

  const homeBenchId = context?.benches?.owned[0]?.sandbox_id;
  const canInvite = agentChat && viewerId === "bench" && !!selectedSwarmId && !!context?.benches?.owned.some(
    b => b.sandbox_id === scopedBenchId && (b.track === "guest" || (b.track === "operator" && context.session?.role === "admin"))
  );
  const action = context?.channelAction;
  useEffect(() => {
    if (!visible || !action || !context) return;
    if (action.inviteId) {
      if (incoming.some(item => item.invite_id === action.inviteId)) setInvitationId(action.inviteId);
      else context.notify("This channel invitation is no longer available.", "error");
    } else {
      if (invitationId) { setInvitationId(""); return; }
      if (!swarmsApiClient) return;
      if (action.channel && swarms.some(item => item.id === action.channel) && action.channel !== selectedSwarmId) {
        setSelectedSwarmId(action.channel);
        return;
      }
      if (canInvite && (!action.channel || action.channel === selectedSwarmId)) setInviteEditor("new");
      else context.notify("Open an owned chat channel to invite a member.", "error");
    }
    context.setChannelAction?.();
  }, [action, visible, context, incoming, invitationId, swarmsApiClient, swarms, selectedSwarmId, canInvite]);
  useEffect(() => {
    if (!hireOpen || !agentChat || !homeBenchId) return;
    const controller = new AbortController();
    baseApiClient.forBench(homeBenchId).listSwarms(controller.signal).then((raw) => {
      if (controller.signal.aborted || asRecord(raw)?.viewerId !== "bench") return;
      setProfiles(normalizeSwarms(raw).flatMap((channel) =>
        channel.id === selectedSwarmId && homeBenchId === scopedBenchId ? [] :
        channel.members.filter((m) => !m.archived && !m.conversation?.startsWith("project:") && (m.owner?.id ?? "bench") === "bench" &&
          m.name !== "coordinator" && DEFAULT_ROLES.some((r) => r.roleId === m.roleId))
          .map((member) => ({ member, channel: channel.id }))
      ));
    }).catch(() => {
      if (!controller.signal.aborted) setHireError("Couldn’t load agents from your own bench.");
    });
    return () => controller.abort();
  }, [hireOpen, agentChat, baseApiClient, homeBenchId, scopedBenchId, selectedSwarmId]);

  const createChannel = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const generation = selectionGenRef.current;
    setCreatingChannel(true);
    setChannelError("");
    try {
      const result = await apiClient.createChannel(String(data.get("channel")), String(data.get("goal")), parentDirectory);
      if (generation !== selectionGenRef.current) return;
      const [channel] = normalizeSwarms(result);
      if (!channel) throw new Error("Missing channel");
      setSwarms((prev) => [...prev, channel]);
      setSelectedSwarmId(channel.id);
      setMobilePane("board");
      syncDialogOpen(channelDialog.current, false);
      form.reset();
    } catch (error) {
      if (generation === selectionGenRef.current) setChannelError(error instanceof ApiError ? error.userMessage : "Couldn’t create channel.");
    } finally {
      setCreatingChannel(false);
    }
  };

  const modelOptions = useMemo(() => {
    const set = new Set<string>();
    if (policy.defaultModel) set.add(policy.defaultModel);
    for (const route of localModels) set.add(route);
    for (const m of availableModelsProp ?? []) set.add(m);
    for (const m of activeSwarm?.availableModels ?? []) set.add(m);
    for (const member of members) {
      if (member.model) set.add(member.model);
    }
    return Array.from(set).filter((name) => !agentChat || /^anvil\/llm\.[a-z0-9._-]+$/i.test(name));
  }, [policy.defaultModel, availableModelsProp, activeSwarm, members, localModels, agentChat]);

  const timeline = useMemo<ChannelPost[]>(() => agentChat ? channelTimeline(posts, memberRoleMap) : posts,
    [agentChat, posts, memberRoleMap]);

  // Keep the original timeline for PRD sources and mounted answer forms.
  const afterClear = useCallback((post: ChannelPost) =>
    post.seq > clearedThrough || (post.thread?.at(-1)?.seq ?? 0) > clearedThrough,
    [clearedThrough]);

  // Post counts per kind
  const kindCounts = useMemo(() => {
    const counts: Record<BoardFilterKind, number> = {
      all: 0,
      message: 0,
      brief: 0,
      decision: 0,
      review: 0,
      budget: 0,
      system: 0,
    };
    for (const post of timeline) {
      if (!afterClear(post)) continue;
      counts.all += 1;
      counts[post.kind] += 1;
    }
    return counts;
  }, [timeline, afterClear]);

  const filteredPosts = useMemo(() => {
    if (filterKind === "all") return timeline;
    return timeline.filter((p) => p.kind === filterKind);
  }, [timeline, filterKind]);

  const hiddenPostCount = Math.max(0, kindCounts[filterKind] - visibleLimit);
  const visiblePosts = (clearedThrough ? filteredPosts.filter(afterClear) : filteredPosts).slice(-visibleLimit);
  // Preserve hidden forms without spending visible slots on them. A late reply can revive an older root.
  const mountedPosts = clearedThrough
    ? [...filteredPosts.slice(-visibleLimit).filter(post => !afterClear(post)), ...visiblePosts]
    : visiblePosts;

  const activeMoreFilter = MORE_FILTER_KINDS.find((k) => k.id === filterKind);

  const feed = useRef<HTMLDivElement>(null);
  const followReplies = useRef(true);
  const programmaticScroll = useRef<number | null>(null);
  const latestPost = visiblePosts.at(-1)?.seq;
  const accountAnchor = account?.anchor;
  const restoredAnchor = useRef<typeof accountAnchor>(undefined);
  const defaultFeed = filterKind === "all" && !clearedThrough;
  useLayoutEffect(() => {
    if (!visible || !feed.current?.clientHeight || !defaultFeed || !latestPost || !accountAnchor ||
      restoredAnchor.current === accountAnchor) return;
    const el = feed.current;
    const index = timeline.findIndex(post => post.seq === accountAnchor.seq);
    if (index >= 0 && timeline.length - index > visibleLimit) {
      setVisibleLimit(timeline.length - index);
      return;
    }
    restoredAnchor.current = accountAnchor;
    const item = el.querySelector<HTMLElement>(`[data-post-seq="${accountAnchor.seq}"]`);
    followReplies.current = !item;
    if (item) {
      const box = item.getBoundingClientRect();
      el.scrollTop += box.top - el.getBoundingClientRect().top + box.height * accountAnchor.offset;
      programmaticScroll.current = el.scrollTop;
    }
  }, [accountAnchor, defaultFeed, visible, latestPost, timeline, visibleLimit, mobilePane, sidePanel]);
  useLayoutEffect(() => {
    if (!accountAnchor?.seq) followReplies.current = true;
  }, [selectedSwarmId, filterKind, scopedBenchId, accountAnchor]);
  useLayoutEffect(() => {
    if (visible && feed.current && followReplies.current) {
      feed.current.scrollTop = feed.current.scrollHeight;
      programmaticScroll.current = feed.current.scrollTop;
    }
  }, [latestPost, mobilePane, sidePanel, filterKind, visible, clearedThrough]);

  const addressAgent = (handle = "") => {
    if (submittingPost) return;
    setMobilePane("board");
    const next = handle && extractMentions(draft).includes(handle) ? draft
      : draft.trimEnd() + (draft.trim() ? " " : "") + "@" + (handle ? handle + " " : "");
    setDraft(next);
    updateAutocomplete(next, next.length);
    window.requestAnimationFrame(() => {
      textareaRef.current?.focus();
      textareaRef.current?.setSelectionRange(next.length, next.length);
    });
  };

  const mentionCandidates = useMemo(() => {
    const list: Array<{ handle: string; detail: string }> = [
      ...activeMembers.map((m) => ({
        handle: m.name,
        detail: m.roleTitle,
      })),
      { handle: "all", detail: "Notify all active agents" },
    ];
    if (mentionQuery === null) return [];
    const q = mentionQuery.toLowerCase();
    return list.filter(
      (item) =>
        item.handle.toLowerCase().includes(q) ||
        item.detail.toLowerCase().includes(q)
    );
  }, [activeMembers, mentionQuery]);

  const updateAutocomplete = (value: string, caret: number) => {
    setCommandsOpen(COMMAND_PREFIX.test(value));
    const beforeCaret = value.slice(0, caret);
    const match = ACTIVE_MENTION_QUERY_RE.exec(beforeCaret);
    if (!match) {
      setMentionQuery(null);
      setMentionStartIndex(-1);
      setSuggestionIndex(0);
      return;
    }
    const query = match[1] ?? "";
    const atPos = beforeCaret.length - query.length - 1;
    setMentionQuery(query);
    setMentionStartIndex(atPos);
    setSuggestionIndex(0);
  };

  const applyMentionCandidate = (handle: string) => {
    const el = textareaRef.current;
    const caret = el?.selectionStart ?? draft.length;
    if (mentionStartIndex < 0) return;

    const before = draft.slice(0, mentionStartIndex);
    const after = draft.slice(caret);
    const inserted = `@${handle} `;
    const nextValue = `${before}${inserted}${after}`;

    setDraft(nextValue);
    setMentionQuery(null);
    setMentionStartIndex(-1);
    setSuggestionIndex(0);

    const nextCaret = before.length + inserted.length;
    window.requestAnimationFrame(() => {
      if (textareaRef.current) {
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(nextCaret, nextCaret);
      }
    });
  };

  const stateUnavailable = bench?.runtime?.ui?.capabilities?.state_unavailable;
  const hasProjects = channelProjects && swarmsApiClient === apiClient && !!selectedSwarmId;
  const lead = activeMembers.find(m=>m.roleId==="prd-lead" && !m.paused && (m.owner?.id ?? "bench") === "bench");
  const canDraft = (post: ChannelPost) => post.kind === "message" && post.thread?.[0].seq !== post.seq &&
    (memberRoleMap.get(post.from)?.roleId==="prd-lead" || (post.from==="coordinator" && (post.requestId?.endsWith(":answer:repo") || post.requestId?.endsWith(":direct:repo") || !post.mentions.some(name=>name!=="coordinator"))));
  const latestPlan = timeline.slice().reverse().find(canDraft)?.seq;
  const ownerQuestions = hasProjects && viewerId === "bench" && agentChat && !!latestPlan;
  const answered = new Set(posts.map(post => post.requestId));
  const generation = selectionGenRef.current;
  const openProject = (source: number) => {
    setSidePanel("state");
    setMobilePane("state");
    projectPanel.current?.draft(source);
  };

  const commands = [
    { handle: "/clear", detail: "Hide earlier messages for me" },
    ...(clearedThrough ? [{ handle: "/restore", detail: "Show earlier messages" }] : []),
    { handle: "/projects", detail: "Open Projects" },
    { handle: "/members", detail: "Open Members" },
    ...(ownerQuestions ? [{ handle: "/prd", detail: "Preview PRD · optional #reply" }] : []),
  ];
  const commandPrefix = COMMAND_PREFIX.test(draft) ? draft.toLowerCase() : "";
  const suggestions = commandsOpen
    ? commands.filter(command => command.handle.startsWith(commandPrefix))
    : mentionCandidates;
  const activeSuggestion = suggestionIndex < suggestions.length ? suggestionIndex : 0;
  const activeOptionId = suggestions.length ? suggestionListId + "-" + activeSuggestion : undefined;
  useLayoutEffect(() => {
    if (activeOptionId) document.getElementById(activeOptionId)?.scrollIntoView?.({block: "nearest"});
  }, [activeOptionId]);

  function runCommand(command: string, consumeDraft: boolean, source = latestPlan) {
    setCommandsOpen(false);
    setComposerError(null);
    if (command === "/clear" || command === "/restore") {
      followReplies.current = true;
      // Raw posts are sequence-sorted and include every reply before channelTimeline groups them.
      setClearedThrough(command === "/clear" ? posts.at(-1)?.seq ?? 0 : 0);
      setFilterKind("all");
    } else if (command === "/projects" || command === "/members") {
      const panel = command === "/projects" ? "state" : "roster";
      setSidePanel(panel);
      setMobilePane(panel);
    } else if (command === "/prd") {
      if (!hasProjects || viewerId !== "bench" || !source || !timeline.some(p => p.seq === source && canDraft(p))) {
        setComposerError("The channel owner can use /prd with a coordinator or PRD Lead reply number.");
        return;
      }
      openProject(source);
    } else {
      setComposerError("Unknown command. Type / to see available commands.");
      return;
    }
    if (consumeDraft) setDraft("");
  }

  function chooseSuggestion(handle: string) {
    if (commandsOpen) runCommand(handle, !!commandPrefix);
    else applyMentionCandidate(handle);
  }

  // Composer submit with deterministic request_id reused ONLY on identical retry
  // Guarded by monotonic selectionGenRef + postOpSeqRef so A -> B -> A switches
  // cannot allow a stale POST response to wipe a newer draft on swarm A.
  const submitBoardPost = async () => {
    const targetSwarmId = selectedSwarmId;
    if (!canPost || !targetSwarmId || submittingPost || restoring || account?.status === "conflict") return;
    const trimmed = draft.trim();
    if (!trimmed) {
      setComposerError("Enter a message before posting to the board.");
      return;
    }

    const projectCommand = /^(?:@coordinator\s+)?\/prd(?:\s+#?(\d+))?$/i.exec(trimmed);
    if (projectCommand) return runCommand("/prd", true, projectCommand[1] ? Number(projectCommand[1]) : latestPlan);
    if (/^\/[a-z-]*$/i.test(trimmed)) return runCommand(trimmed.toLowerCase(), true);
    if (/^\/(clear|restore|projects|members|prd)\s/i.test(trimmed)) {
      setComposerError("Check the command. Only /prd accepts a reply number.");
      return;
    }
    setCommandsOpen(false);
    const expectedGen = selectionGenRef.current;
    const opSeq = ++postOpSeqRef.current;
    const isCurrentOp = () =>
      selectionGenRef.current === expectedGen &&
      postOpSeqRef.current === opSeq &&
      activeSwarmIdRef.current === targetSwarmId;

    const requestId = composer.requestId ?? generateRequestId("post");
    const savingDraft = account ? account.prepare(requestId) : local.sending(requestId);
    setSubmittingPost(true);
    setComposerError(null);

    try {
      if (account && !await savingDraft) {
        if (isCurrentOp()) setComposerError("Draft changed. Review it before sending.");
        return;
      }
      if (!isCurrentOp()) return;
      const res = await apiClient.postBoardMessage<unknown>(targetSwarmId, {
        body: trimmed,
        kind: postKind,
        request_id: requestId,
      });

      composer.confirmed(requestId);
      if (!isCurrentOp()) return;

      followReplies.current = true;
      account?.move({seq:0,offset:0});
      // Merge returned post locally WITHOUT advancing the SSE resume cursor so
      // intervening events created during SSE backoff are never skipped.
      const returnedPost = normalizePost(res);
      if (returnedPost) {
        setPosts((prev) => mergePosts(prev, [returnedPost]));
      }

      if (filterKind !== "all" && filterKind !== postKind) setFilterKind("all");
      setMentionQuery(null);
      setMentionStartIndex(-1);
    } catch (err) {
      if (!isCurrentOp()) return;
      const msg =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to post to the board. Retry to send with the same request ID.";
      setComposerError(msg);
      notify?.(msg, "error");
    } finally {
      if (isCurrentOp()) {
        setSubmittingPost(false);
        window.requestAnimationFrame(() => {
          if (isCurrentOp() && document.activeElement === document.body) textareaRef.current?.focus();
        });
      }
    }
  };

  const handleComposerFormSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void submitBoardPost();
  };

  const handleComposerKeyDown = (
    event: ReactKeyboardEvent<HTMLTextAreaElement>
  ) => {
    if (event.nativeEvent.isComposing || (event.key === "Enter" && event.shiftKey)) return;
    if (event.key === "Escape" && (commandsOpen || mentionQuery !== null)) {
      event.preventDefault();
      setCommandsOpen(false);
      setMentionQuery(null);
    } else if (suggestions.length && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
      event.preventDefault();
      const offset = event.key === "ArrowDown" ? 1 : -1;
      setSuggestionIndex((activeSuggestion + offset + suggestions.length) % suggestions.length);
    } else if (event.key === "Tab" && suggestions.length) {
      if (commandsOpen && draft && !commandPrefix) return;
      event.preventDefault();
      if (commandsOpen) {
        setDraft(suggestions[activeSuggestion].handle + " ");
        setCommandsOpen(false);
      } else applyMentionCandidate(suggestions[activeSuggestion].handle);
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (suggestions.length && !event.metaKey && !event.ctrlKey) {
        chooseSuggestion(suggestions[activeSuggestion].handle);
      } else {
        setMentionQuery(null);
        void submitBoardPost();
      }
    }
  };

  // Per-bot scoped mutation helper
  const runScopedBotAction = async (
    botName: string,
    pendingLabel: string,
    payload: MutateSwarmMemberRequest,
    applyLocalFallback: (prev: SwarmMember) => SwarmMember,
    successToast: string
  ) => {
    const targetSwarmId = selectedSwarmId;
    if (!targetSwarmId) return;
    if (pendingByBot.has(botName)) return;

    const expectedGen = selectionGenRef.current;
    const isSameSelection = () =>
      selectionGenRef.current === expectedGen &&
      activeSwarmIdRef.current === targetSwarmId;

    setPendingByBot((prev) => {
      const next = new Map(prev);
      next.set(botName, pendingLabel);
      return next;
    });
    setBotErrorByName((prev) => {
      if (!prev.has(botName)) return prev;
      const next = new Map(prev);
      next.delete(botName);
      return next;
    });

    try {
      const res = await apiClient.mutateSwarmMember<unknown>(
        targetSwarmId,
        payload
      );
      if (!isSameSelection()) return;
      const resRec = asRecord(res);
      const returnedMember = resRec ? asRecord(resRec.member) ?? (typeof resRec.name === "string" ? resRec : null) : null;

      if (returnedMember) {
        setMembers((prev) => mergeMemberPatch(prev, returnedMember, policy));
      } else {
        setMembers((prev) =>
          prev.map((m) => (m.name === botName ? applyLocalFallback(m) : m))
        );
      }
      notify?.(successToast, "ok");
    } catch (err) {
      if (!isSameSelection()) return;
      const msg =
        err instanceof ApiError
          ? err.userMessage
          : `Unable to update @${botName}. Try again in a moment.`;
      setBotErrorByName((prev) => {
        const next = new Map(prev);
        next.set(botName, msg);
        return next;
      });
      notify?.(msg, "error");
    } finally {
      if (isSameSelection()) {
        setPendingByBot((prev) => {
          if (!prev.has(botName)) return prev;
          const next = new Map(prev);
          next.delete(botName);
          return next;
        });
      }
    }
  };

  const handleTogglePause = (member: SwarmMember) => {
    const nextPaused = !member.paused;
    void runScopedBotAction(
      member.name,
      nextPaused ? "pause" : "resume",
      {
        action: nextPaused ? "pause" : "resume",
        name: member.name,
      },
      (m) => ({ ...m, paused: nextPaused }),
      nextPaused ? `Paused @${member.name}.` : `Resumed @${member.name}.`
    );
  };

  const closeArchiveDialog = useCallback(() => {
    setArchiveTarget(null);
  }, []);

  const closeBudgetDialog = useCallback(() => {
    if (budgetSubmitting) return;
    setBudgetTarget(null);
    setBudgetError(null);
  }, [budgetSubmitting]);

  const closeHireDialog = useCallback(() => {
    if (hireSubmitting) return;
    setHireOpen(false);
  }, [hireSubmitting]);

  const openBudgetModal = (
    member: SwarmMember,
    trigger: HTMLButtonElement | null
  ) => {
    budgetTriggerRef.current = trigger;
    setBudgetTarget(member);
    setBudgetMaxTokens(String(member.budget.maxTokens));
    setBudgetOnLimit(member.budget.onLimit);
    setBudgetForceResume(false);
    setBudgetError(null);
  };

  const handleBudgetSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const targetSwarmId = selectedSwarmId;
    if (!targetSwarmId || !budgetTarget || budgetSubmitting) return;

    const dynamic = budgetTarget.conversation?.startsWith("project:");
    const limits = dynamic ? readPreferences(event.currentTarget)
      : agentChat ? readAgentLimits(event.currentTarget) : {};
    const keepBudget = dynamic || budgetOff(budgetTarget);
    const parsedMaxTokens = keepBudget ? budgetTarget.budget.maxTokens : Number.parseInt(budgetMaxTokens.trim(), 10);
    const onLimit = keepBudget ? budgetTarget.budget.onLimit : budgetOnLimit;
    if (!Number.isFinite(parsedMaxTokens) || parsedMaxTokens < 0) {
      setBudgetError("Max tokens must be a non-negative integer.");
      return;
    }

    const target = budgetTarget;
    const expectedGen = selectionGenRef.current;
    const isSameSelection = () =>
      selectionGenRef.current === expectedGen &&
      activeSwarmIdRef.current === targetSwarmId;

    setBudgetSubmitting(true);
    setBudgetError(null);

    try {
      const updatePayload: MutateSwarmMemberRequest = {
        action: "update_budget",
        name: target.name,
        budget: {
          ...(!dynamic && { allowedProviders: target.budget.allowedProviders }),
          ...(!keepBudget && { maxTokens: parsedMaxTokens, onLimit }),
          ...limits,
        },
        ...(budgetForceResume ? { force: true } : {}),
      };
      const res = await apiClient.mutateSwarmMember<unknown>(
        targetSwarmId,
        updatePayload
      );
      if (!isSameSelection()) return;

      const resRec = asRecord(res);
      let returnedMember = resRec
        ? asRecord(resRec.member) ??
          (typeof resRec.name === "string" ? resRec : null)
        : null;

      const isStillPaused =
        typeof returnedMember?.paused === "boolean"
          ? returnedMember.paused
          : target.paused;
      if (budgetForceResume && isStillPaused) {
        const resumeRes = await apiClient.mutateSwarmMember<unknown>(
          targetSwarmId,
          {
            action: "resume",
            name: target.name,
            force: true,
          }
        );
        if (!isSameSelection()) return;
        const resumeRec = asRecord(resumeRes);
        const resumedMember = resumeRec
          ? asRecord(resumeRec.member) ??
            (typeof resumeRec.name === "string" ? resumeRec : null)
          : null;
        if (resumedMember) {
          returnedMember = resumedMember;
        } else if (returnedMember) {
          returnedMember = { ...returnedMember, paused: false };
        }
      }

      if (returnedMember) {
        setMembers((prev) => mergeMemberPatch(prev, returnedMember!, policy));
      } else {
        setMembers((prev) =>
          prev.map((m) =>
            m.name === target.name
              ? {
                  ...m,
                  budget: {
                    ...m.budget,
                    maxTokens: parsedMaxTokens,
                    ...limits,
                    onLimit,
                  },
                  paused: budgetForceResume ? false : m.paused,
                }
              : m
          )
        );
      }

      setBudgetTarget(null);
      notify?.(
        budgetForceResume
          ? `Updated budget and resumed @${target.name}.`
          : `Saved settings for @${target.name}.`,
        "ok"
      );
    } catch (err) {
      if (!isSameSelection()) return;
      const msg =
        err instanceof ApiError
          ? err.userMessage
          : `Unable to update budget for @${target.name}. Try again in a moment.`;
      setBudgetError(msg);
      notify?.(msg, "error");
    } finally {
      if (isSameSelection()) {
        setBudgetSubmitting(false);
      }
    }
  };

  const handleConfirmArchive = async () => {
    if (!archiveTarget) return;
    const target = archiveTarget;
    setArchiveTarget(null);
    await runScopedBotAction(
      target.name,
      "archive",
      {
        action: "archive",
        name: target.name,
      },
      (m) => ({ ...m, archived: true, paused: true }),
      `Archived @${target.name}.`
    );
  };

  const handleRestoreBot = (member: SwarmMember) => {
    void runScopedBotAction(
      member.name,
      "restore",
      {
        action: "restore",
        name: member.name,
      },
      (m) => ({ ...m, archived: false, paused: false }),
      `Restored @${member.name}.`
    );
  };

  const handleModelSelection = (member: SwarmMember, nextModel: string) => {
    if (!nextModel || nextModel === (member.model ?? policy.defaultModel)) {
      setPendingMeteredModel((prev) => {
        if (!prev.has(member.name)) return prev;
        const next = new Map(prev);
        next.delete(member.name);
        return next;
      });
      return;
    }

    if (
      policy.requireOptInForMetered &&
      isMeteredModel(nextModel, policy, member)
    ) {
      setPendingMeteredModel((prev) => {
        const next = new Map(prev);
        next.set(member.name, nextModel);
        return next;
      });
      return;
    }

    void runScopedBotAction(
      member.name,
      "model",
      {
        action: "set_model",
        name: member.name,
        model: nextModel,
        meteredOptIn: false,
      },
      (m) => ({ ...m, model: nextModel, fallbackActive: false }),
      `Switched @${member.name} to ${nextModel}.`
    );
  };

  const handleConfirmMeteredModel = (member: SwarmMember) => {
    const nextModel = pendingMeteredModel.get(member.name);
    if (!nextModel) return;
    setPendingMeteredModel((prev) => {
      if (!prev.has(member.name)) return prev;
      const next = new Map(prev);
      next.delete(member.name);
      return next;
    });
    void runScopedBotAction(
      member.name,
      "model",
      {
        action: "set_model",
        name: member.name,
        model: nextModel,
        meteredOptIn: true,
      },
      (m) => ({ ...m, model: nextModel, fallbackActive: false }),
      `Switched @${member.name} to metered model ${nextModel}.`
    );
  };

  // Origin-pinned postMessage deep-link + callback for Open transcript / Focus worktree
  const dispatchBridgeMessage = useCallback(
    (msg: RuntimeBridgeMessage) => {
      onBridgeMessage?.(msg);
      if (typeof document !== "undefined") {
        const runtimeFrame = document.querySelector<HTMLIFrameElement>(
          'iframe[data-anvil-runtime="true"]'
        );
        if (runtimeFrame?.contentWindow) {
          runtimeFrame.contentWindow.postMessage(msg, resolvedRuntimeOrigin);
        }
      }
    },
    [onBridgeMessage, resolvedRuntimeOrigin]
  );

  const handleOpenTranscript = (member: SwarmMember) => {
    if (agentChat) return setProfileName(member.name);
    if (!member.conversation) return;
    onOpenConversation?.(member.conversation, member.name);
    dispatchBridgeMessage({
      type: "anvil:open-conversation",
      payload: { conversationKey: member.conversation },
    });
    notify?.(`Opening transcript for @${member.name}.`, "ok");
  };

  const handleFocusWorktree = useCallback(
    (worktreePath: string, branch: string) => {
      dispatchBridgeMessage({
        type: "anvil:focus-worktree",
        payload: { path: worktreePath, branch },
      });
      notify?.(`Focused worktree ${worktreePath}.`, "ok");
    },
    [dispatchBridgeMessage, notify]
  );

  // Hire role submission
  const hireNeedsMeteredOptIn =
    policy.requireOptInForMetered && isMeteredModel(hireModel, policy);

  const openHireModal = (trigger?: HTMLButtonElement | null) => {
    if (trigger) {
      hireTriggerRef.current = trigger;
    }
    setProfiles([]);
    setProfileIndex("");
    setSpecialty("");
    setHireName("");
    setHireRoleId("implementer");
    setHireWorkspaceMode("branch");
    setHireModel(policy.defaultModel);
    setHireMaxTokens(String(policy.defaultMaxTokens ?? 200000));
    setHireOnLimit(policy.defaultOnLimit);
    setHireMeteredOptIn(false);
    setHireError(null);
    hireRequestIdRef.current = generateRequestId("hire");
    setHireOpen(true);
  };

  const handleHireSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const targetSwarmId = selectedSwarmId;
    if (!canBring || !targetSwarmId || hireSubmitting) return;

    if (agentChat && !modelOptions.includes(hireModel)) {
      setHireError("Choose a model available on this bench.");
      return;
    }
    const cleanName = hireName.trim().toLowerCase();
    if (agentChat && (cleanName === "coordinator" || cleanName.startsWith("coord-"))) {
      setHireError("This handle is reserved for a coordinator.");
      return;
    }
    if (!SAFE_MEMBER_NAME_RE.test(cleanName)) {
      setHireError(
        "Handle must start with a lowercase letter or digit and use only a-z, 0-9, -, or _ (max 32 chars)."
      );
      return;
    }
    if (RESERVED_BOT_HANDLES.has(cleanName)) {
      setHireError(
        `Handle "@${cleanName}" is reserved for board addressing. Choose a distinct bot handle.`
      );
      return;
    }

    const limits = agentChat ? readAgentLimits(event.currentTarget) : {};
    const keepBudget = unlimited(viewerId, hireModel);
    const parsedMaxTokens = keepBudget ? profile?.budget.maxTokens ?? policy.defaultMaxTokens ?? 200000 : Number.parseInt(hireMaxTokens.trim(), 10);
    const onLimit = keepBudget ? profile?.budget.onLimit ?? policy.defaultOnLimit : hireOnLimit;
    if (!Number.isFinite(parsedMaxTokens) || parsedMaxTokens < 0) {
      setHireError("Max tokens must be a non-negative integer.");
      return;
    }

    if (hireNeedsMeteredOptIn && !hireMeteredOptIn) {
      setHireError(
        "Confirm metered provider opt-in before hiring a bot on a metered model."
      );
      return;
    }

    const requestId =
      hireRequestIdRef.current ?? (hireRequestIdRef.current = generateRequestId("hire"));

    const expectedGen = selectionGenRef.current;
    const isSameSelection = () =>
      selectionGenRef.current === expectedGen &&
      activeSwarmIdRef.current === targetSwarmId;

    setHireSubmitting(true);
    setHireError(null);

    try {
      const res = await apiClient.mutateSwarmMember<unknown>(targetSwarmId, {
        action: "hire",
        name: cleanName,
        roleId: hireRoleId.trim() || "implementer",
        ...(hireRoleId === "specialist" && { specialty: specialty.trim() }),
        workspaceMode: agentChat && !hasProjects ? "inherit" : hireWorkspaceMode,
        model: hireModel.trim() || policy.defaultModel,
        budget: {
          allowedProviders: policy.allowedProviders,
          maxTokens: parsedMaxTokens,
          ...limits,
          onLimit,
        },
        meteredOptIn: hireNeedsMeteredOptIn ? hireMeteredOptIn : false,
        request_id: requestId,
      });

      if (!isSameSelection()) return;

      const resRec = asRecord(res);
      const returnedMember = resRec
        ? asRecord(resRec.member) ?? (typeof resRec.name === "string" ? resRec : null)
        : null;

      if (returnedMember) {
        setMembers((prev) => mergeMemberPatch(prev, returnedMember, policy));
      } else {
        const synthetic: SwarmMember = {
          name: cleanName,
          roleId: hireRoleId.trim() || "implementer",
          roleTitle:
            DEFAULT_ROLES.find((r) => r.roleId === hireRoleId)?.label.split(" (")[0] ??
            hireRoleId,
          roleSource: "local",
          conversation: null,
          workspaceMode: agentChat && !hasProjects ? "inherit" : hireWorkspaceMode,
          worktreePath: null,
          model: hireModel.trim() || policy.defaultModel,
          budget: {
            allowedProviders: policy.allowedProviders,
            maxTokens: parsedMaxTokens,
            ...limits,
            onLimit,
          },
          tokensUsed: 0,
          paused: false,
          fallbackActive: false,
          archived: false,
          joinedAt: Date.now(),
        };
        setMembers((prev) =>
          prev.some((m) => m.name === cleanName) ? prev : [...prev, synthetic]
        );
      }

      setHireOpen(false);
      hireRequestIdRef.current = null;
      notify?.(`Added @${cleanName}.`, "ok");
    } catch (err) {
      if (!isSameSelection()) return;
      const msg =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to hire that role right now. Review the form and try again.";
      setHireError(msg);
    } finally {
      if (isSameSelection()) {
        setHireSubmitting(false);
      }
    }
  };

  // Export replay snapshot (single fetch; downloads BOTH board.jsonl and members.json when JSON replay bundle is returned, and preserves raw NDJSON responses)
  const triggerBlobDownload = (
    content: string,
    filename: string,
    mimeType: string
  ) => {
    if (
      typeof URL === "undefined" ||
      typeof URL.createObjectURL !== "function" ||
      typeof document === "undefined"
    ) {
      return;
    }
    const blob = new Blob([content], { type: mimeType });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
  };

  const handleExportReplay = async () => {
    const targetSwarmId = selectedSwarmId;
    if (!targetSwarmId || exportingReplay) return;
    setExportingReplay(true);

    try {
      const replayUrl = apiClient
        .swarmBoardEventsUrl(targetSwarmId)
        .replace(/\/board\/events(\?.*)?$/, "/replay$1");
      const rawRes = await sseFetch(replayUrl, {
        method: "GET",
        headers: {
          Accept: "application/json, application/x-ndjson;q=0.9",
        },
        credentials: "same-origin",
        cache: "no-store",
      });

      if (!rawRes.ok) {
        let errCode = `http_${rawRes.status}`;
        try {
          const parsed = (await rawRes.json()) as { error?: unknown };
          if (typeof parsed.error === "string" && parsed.error.trim()) {
            errCode = parsed.error.trim();
          }
        } catch {
          // Ignore non-JSON error body.
        }
        throw new ApiError(
          rawRes.status,
          errCode,
          mapPlainLanguageError(rawRes.status, errCode)
        );
      }

      const contentType = (rawRes.headers.get("Content-Type") ?? "").toLowerCase();
      const rawText = await rawRes.text();

      const downloads: Array<{
        content: string;
        filename: string;
        mimeType: string;
      }> = [];

      const isJsonResponse =
        contentType.includes("application/json") || contentType.includes("+json");
      const isNdjsonResponse =
        contentType.includes("ndjson") ||
        contentType.includes("jsonl") ||
        contentType.includes("text/plain");

      if (isJsonResponse && !isNdjsonResponse) {
        if (!rawText.trim()) {
          downloads.push({
            content: "{}",
            filename: `swarm-${targetSwarmId}-replay.json`,
            mimeType: "application/json",
          });
        } else {
          const parsed: unknown = JSON.parse(rawText);
          if (typeof parsed === "string") {
            downloads.push({
              content: parsed,
              filename: `swarm-${targetSwarmId}-board.jsonl`,
              mimeType: "application/x-ndjson",
            });
          } else {
            const rec = asRecord(parsed);
            const boardJsonl =
              rec && typeof rec.board_jsonl === "string"
                ? rec.board_jsonl
                : rec && typeof rec.boardJsonl === "string"
                  ? rec.boardJsonl
                  : null;
            const membersJson =
              rec && typeof rec.members_json === "string"
                ? rec.members_json
                : rec && typeof rec.membersJson === "string"
                  ? rec.membersJson
                  : rec && Array.isArray(rec.members)
                    ? JSON.stringify(rec.members, null, 2)
                    : null;

            if (boardJsonl !== null) {
              downloads.push({
                content: boardJsonl,
                filename: `swarm-${targetSwarmId}-board.jsonl`,
                mimeType: "application/x-ndjson",
              });
            }
            if (membersJson !== null) {
              downloads.push({
                content: membersJson,
                filename: `swarm-${targetSwarmId}-members.json`,
                mimeType: "application/json",
              });
            }
            if (downloads.length === 0) {
              downloads.push({
                content: JSON.stringify(parsed, null, 2),
                filename: `swarm-${targetSwarmId}-replay.json`,
                mimeType: "application/json",
              });
            }
          }
        }
      } else {
        downloads.push({
          content: rawText,
          filename: `swarm-${targetSwarmId}-board.jsonl`,
          mimeType: "application/x-ndjson",
        });
      }

      for (const item of downloads) {
        triggerBlobDownload(item.content, item.filename, item.mimeType);
      }

      const summaryNames = downloads.map((d) => d.filename).join(" & ");
      notify?.(`Exported replay snapshot (${summaryNames}).`, "ok");
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to export swarm replay right now.";
      notify?.(msg, "error");
    } finally {
      setExportingReplay(false);
    }
  };

  const handlePrimaryFilterKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>,
    index: number
  ) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % PRIMARY_FILTER_TABS.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex =
        (index - 1 + PRIMARY_FILTER_TABS.length) % PRIMARY_FILTER_TABS.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = PRIMARY_FILTER_TABS.length - 1;
    }
    if (nextIndex === null) return;
    event.preventDefault();
    const nextTab = PRIMARY_FILTER_TABS[nextIndex];
    setFilterKind(nextTab.id);
    setMoreOpen(false);
    filterTabRefs.current[nextTab.id]?.focus();
  };

  const handleMobilePaneKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>,
    index: number
  ) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % MOBILE_PANES.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + MOBILE_PANES.length) % MOBILE_PANES.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = MOBILE_PANES.length - 1;
    }
    if (nextIndex === null) return;
    event.preventDefault();
    const nextPane = MOBILE_PANES[nextIndex];
    setMobilePane(nextPane);
    mobileTabRefs.current[nextPane]?.focus();
  };

  const switcher = !navigation && context?.benches && (incoming.length > 0 ||
    (!channelNavigation && context.benches.owned.length + context.benches.invited.length > 1)) && (
    <select className="input chat-bench-switch" aria-label={channelNavigation ? "Shared channels" : "Switch bench or shared channel"}
      value={invited ? "channel:"+invited.invite_id : "bench:"+scopedBenchId}
      onChange={event=>{
        const value=event.target.value;
        if(value.startsWith("channel:")){setInvitationId(value.slice(8));return;}
        const target=value.slice(6);
        if(target===context.activeBenchId)setInvitationId("");
        else void context.selectBench(target).then(ok=>{if(ok)setInvitationId("");});
      }}>
      {channelNavigation ? <option value={"bench:"+context.activeBenchId}>My channels</option> :
      <optgroup label="Benches">
        {[...context.benches.owned,...context.benches.invited].map(b=>
          <option key={b.sandbox_id} value={"bench:"+b.sandbox_id}>{b.relationship==="owner"?"My bench":"@"+b.owner_username+"’s bench"}</option>)}
      </optgroup>}
      {!!incoming.length && <optgroup label="Shared channels">{incoming.map(item=>
        <option key={item.invite_id} value={"channel:"+item.invite_id}>@{item.owner_username} / #{item.channel_id}</option>)}</optgroup>}
    </select>
  );

  return (
    <div className="swarm-room" data-testid="swarm-control-room">
      {channelNavigation && navigation && (selectedSwarmId||incoming.length>0) && createPortal(
        <div className="channel-navigation">
          {invited && <button className="channel-link" onClick={() => { setInvitationId(""); channelNavigation.openChat(); }}>
            <span aria-hidden="true">←</span> Back to my channels
          </button>}
          <div className="nav-group">
            <div className="nav-section-label channel-heading">Channels
              {visible && agentChat && viewerId === "bench" && <button title="New channel" aria-label="New channel"
                onClick={() => { channelNavigation.openChat(); syncDialogOpen(channelDialog.current, true); }}>+</button>}
            </div>
            {swarms.map((channel) => (
              <button key={channel.id} className="channel-link" aria-pressed={selectedSwarmId === channel.id}
                onClick={() => { setSelectedSwarmId(channel.id); channelNavigation.openChat(); }}>
                <span aria-hidden="true">#</span> {channel.id}
              </button>
            ))}
          </div>
          {!invited && incoming.length > 0 && <div className="nav-group">
            <div className="nav-section-label">Shared channels</div>
            {incoming.map(item => <button key={item.invite_id} className="channel-link"
              onClick={() => { setInvitationId(item.invite_id); channelNavigation.openChat(); }}>@{item.owner_username} / #{item.channel_id}</button>)}
          </div>}
        </div>, navigation)}
      <header className="swarm-room-header">
        <div className="swarm-room-title-wrap">
          <div className="swarm-room-title-row">
            {invited && <button className="btn btn-sm channel-return" title="Back to my channels" aria-label="Return to my channels"
              onClick={() => setInvitationId("")}>←</button>}
            <h1>{invited && <span>@{invited.owner_username}’s bench / </span>}<span>{selectedSwarmId ? "#" + selectedSwarmId : "Project chat"}</span></h1>
            {selectedSwarmId && swarmStatus !== "active" && (
              <span
                className={
                  swarmStatus === "paused"
                    ? "stamp stamp-amber"
                    : swarmStatus === "completed"
                      ? "stamp stamp-cobalt"
                      : "stamp"
                }
              >
                {swarmStatus}
              </span>
            )}
            {selectedSwarmId && (
              <span
                className="sse-pill"
                role="status"
                aria-live="polite"
                data-testid="sse-status"
              >
                <span
                  className={`sse-dot${
                    sseState === "reconnecting" || sseState === "connecting"
                      ? " reconnecting"
                      : sseState === "offline"
                        ? " offline"
                        : ""
                  }`}
                  aria-hidden="true"
                />
                <span>
                  {sseState === "live"
                    ? <>Live<span className="sr-only"> SSE</span></>
                    : sseState === "reconnecting"
                      ? "Reconnecting"
                      : sseState === "connecting"
                        ? "Connecting"
                        : "Offline"}
                </span>
              </span>
            )}
          </div>
          {switcher}
          {invited && <span className="hint">Channel only · {accessLabel(invited)}</span>}
          {goal && <p className="swarm-room-goal" title={goal}>{goal}</p>}
        </div>

        <div
          className="swarm-room-actions"
          role="toolbar"
          aria-label="Swarm actions"
        >
          {(["state", "roster"] as const).map((panel) => (
            <button type="button" key={panel} className="btn btn-sm panel-toggle"
              aria-expanded={sidePanel === panel} aria-controls={`channel-${panel}`} onClick={() => setSidePanel(sidePanel === panel ? null : panel)}>
              <Icon name={panel === "state" ? "project" : "people"} />
              {panel === "state" ? (hasProjects ? "Projects" : "Project") : "Members · " + memberCount}
            </button>
          ))}
          {!navigation && agentChat && viewerId === "bench" && <button className="btn btn-sm"
            aria-label="New channel" title="New channel" onClick={() => syncDialogOpen(channelDialog.current, true)}>+</button>}
          {!navigation && swarms.length > 1 && (
            <label className="swarm-select-wrap">
              <span className="sr-only">Active swarm board</span>
              <select
                className="input input-sm swarm-select"
                aria-label={agentChat ? "Switch channel" : "Select swarm board"}
                value={selectedSwarmId ?? ""}
                onChange={(e) => setSelectedSwarmId(e.target.value)}
              >
                {swarms.map((s) => (
                  <option key={s.id} value={s.id}>
                    {agentChat ? "#" + s.id : s.id + " (" + s.status + ")"}
                  </option>
                ))}
              </select>
            </label>
          )}
          {canInvite && <button className="btn btn-sm" onClick={() => setInviteEditor("new")}>Invite</button>}
          {!invited && <button
            type="button"
            className="btn btn-sm btn-icon"
            title="Export replay"
            aria-label={exportingReplay ? "Exporting…" : "Export replay"}
            disabled={!selectedSwarmId || exportingReplay}
            aria-busy={exportingReplay}
            onClick={() => void handleExportReplay()}
          >
            <Icon name="download" />
          </button>}
          {canBring && <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!selectedSwarmId}
            onClick={(e) => openHireModal(e.currentTarget)}
          >
            + Add agent
          </button>}
        </div>
      </header>

      {/* Mobile / Tablet Pane Switcher */}
      <nav
        className="swarm-pane-tabs"
        aria-label="Channel views"
        role="tablist"
      >
        <button
          ref={(el) => {
            mobileTabRefs.current.state = el;
          }}
          type="button"
          role="tab"
          aria-selected={mobilePane === "state"}
          tabIndex={mobilePane === "state" ? 0 : -1}
          className={`swarm-pane-tab${mobilePane === "state" ? " active" : ""}`}
          onClick={() => setMobilePane("state")}
          onKeyDown={(e) => handleMobilePaneKeyDown(e, 0)}
        >
          <span>{hasProjects ? "Projects" : "Project"}</span>
          <span className="tab-count tabular">{stateSummary.prdCount}</span>
        </button>
        <button
          ref={(el) => {
            mobileTabRefs.current.board = el;
          }}
          type="button"
          role="tab"
          aria-selected={mobilePane === "board"}
          tabIndex={mobilePane === "board" ? 0 : -1}
          className={`swarm-pane-tab${mobilePane === "board" ? " active" : ""}`}
          onClick={() => setMobilePane("board")}
          onKeyDown={(e) => handleMobilePaneKeyDown(e, 1)}
        >
          <span>Chat</span>
          <span className="tab-count tabular">{posts.length}</span>
        </button>
        <button
          ref={(el) => {
            mobileTabRefs.current.roster = el;
          }}
          type="button"
          role="tab"
          aria-selected={mobilePane === "roster"}
          tabIndex={mobilePane === "roster" ? 0 : -1}
          className={`swarm-pane-tab${mobilePane === "roster" ? " active" : ""}`}
          onClick={() => setMobilePane("roster")}
          onKeyDown={(e) => handleMobilePaneKeyDown(e, 2)}
        >
          <span>Members</span>
          <span className="tab-count tabular">{memberCount}</span>
        </button>
      </nav>

      {/* 3-Pane Workbench Grid */}
      <div className="swarm-grid" data-panel={sidePanel ?? "none"}>
        {/* Pane 1: anvil-rs PRDs & Task Waves */}
        <div
          id="channel-state"
          className={`swarm-pane${mobilePane !== "state" ? " pane-hidden-mobile" : ""}`}
        >
          {hasProjects ? <ChannelProject onState={ownerQuestions ? setProjectState : undefined} update={projectUpdate} key={selectedSwarmId} ref={projectPanel} api={apiClient}
            channel={selectedSwarmId!} owner={viewerId==="bench"} latest={latestPlan} visible={sidePanel==="state" || mobilePane==="state"}
            onAgent={setProfileName} agentName={name=>{const member=memberRoleMap.get(name);return member ? agentLabel(member) : "@"+name}}
            plans={timeline.filter(canDraft)} lead={lead?.name}
            onShare={body=>{if(!canPost){context?.notify("This channel is read only.", "warn");return;}setDraft([draft,body].filter(Boolean).join("\n"));setSidePanel(null);setMobilePane("board");textareaRef.current?.focus()}}>
            {bench && !invited && !stateUnavailable && <StatePanel api={apiClient} benchId={scopedBenchId} onFocusWorktree={handleFocusWorktree} onSummaryChange={setStateSummary}/>}
          </ChannelProject> : invited || stateUnavailable ? <p className="hint">This channel has no project workspace.</p> : <StatePanel
            api={apiClient}
            benchId={scopedBenchId}
            onFocusWorktree={handleFocusWorktree}
            onSummaryChange={setStateSummary}
          />}
        </div>

        {/* Pane 2: Agent Message Board */}
        <section
          className={`swarm-pane${mobilePane !== "board" ? " pane-hidden-mobile" : ""}`}
          aria-label="Agent Message Board"
          data-testid="board-pane"
        >
          {swarmError ? (
            <div className="pane-scroll">
              <div className="swarm-empty" role="alert" data-testid="swarm-error">
                <span className="stamp stamp-red">
                  {swarmError.status === 403 ? "Access Denied" : "Swarm Unavailable"}
                </span>
                <h3>
                  {swarmError.status === 403
                    ? "Not authorized for this bench swarm"
                    : "Swarm control service unavailable"}
                </h3>
                <p>{swarmError.message}</p>
                {swarmError.status !== 403 && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setReloadTick((t) => t + 1)}
                  >
                    Retry connection
                  </button>
                )}
              </div>
            </div>
          ) : swarmsApiClient !== apiClient || (loadingSwarms && !selectedSwarmId) ? (
            <div className="pane-scroll">
              <div className="inline-alert" role="status" aria-live="polite">
                Loading persistent bot swarms…
              </div>
            </div>
          ) : !selectedSwarmId ? (
            <div className="pane-scroll">
              <div className="swarm-empty" data-testid="swarm-empty">
                <span className="stamp stamp-muted">Zero Swarms</span>
                <h3>No active swarm boards in this bench</h3>
                <p>
                  Initialize a PRD or start a persistent swarm in your bench to
                  coordinate @prd-lead, @implementer, and @verifier over the
                  shared board.
                </p>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setReloadTick((t) => t + 1)}
                >
                  Refresh swarms
                </button>
              </div>
            </div>
          ) : (
            <>
              {/* 4 Primary Filter Tabs + More Popover */}
              <div
                className="board-toolbar"
                role="toolbar"
                aria-label="Board post filters"
              >
                <div
                  className="board-filters"
                  role="tablist"
                  aria-label="Filter board posts"
                >
                  {PRIMARY_FILTER_TABS.map((tab, index) => {
                    const isActive = filterKind === tab.id;
                    const isFocusable =
                      isActive || (activeMoreFilter !== undefined && index === 0);
                    return (
                      <button
                        key={tab.id}
                        ref={(el) => {
                          filterTabRefs.current[tab.id] = el;
                        }}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        tabIndex={isFocusable ? 0 : -1}
                        className={`seg-btn${isActive ? " active" : ""}`}
                        onClick={() => {
                          setFilterKind(tab.id);
                          setMoreOpen(false);
                        }}
                        onKeyDown={(e) => handlePrimaryFilterKeyDown(e, index)}
                      >
                        <span>{tab.label}</span>
                        <span className="tab-count tabular">
                          {kindCounts[tab.id]}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <div className="board-more-wrap" ref={moreWrapRef}>
                  <button
                    ref={moreButtonRef}
                    type="button"
                    className={`seg-btn${activeMoreFilter ? " active" : ""}`}
                    aria-haspopup="menu"
                    aria-expanded={moreOpen}
                    aria-controls="board-more-menu"
                    onClick={() => setMoreOpen((prev) => !prev)}
                  >
                    <span>
                      {activeMoreFilter
                        ? `More: ${activeMoreFilter.label} ▾`
                        : "More ▾"}
                    </span>
                  </button>

                  {moreOpen && (
                    <div
                      id="board-more-menu"
                      className="board-more-menu"
                      role="menu"
                      aria-label="Additional post filters"
                    >
                      {MORE_FILTER_KINDS.map((item) => {
                        const isSelected = filterKind === item.id;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            role="menuitemradio"
                            aria-checked={isSelected}
                            className={`board-more-item${isSelected ? " active" : ""}`}
                            onClick={() => {
                              setFilterKind(item.id);
                              setMoreOpen(false);
                              moreButtonRef.current?.focus();
                            }}
                          >
                            <span>{item.label}</span>
                            <span className="tab-count tabular">
                              {kindCounts[item.id]}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

              {sseBanner && (
                <div
                  className={`inline-alert ${sseState === "offline" ? "error" : "warn"}`}
                  role="status"
                  aria-live="polite"
                >
                  {sseBanner}
                </div>
              )}

              {clearedThrough > 0 && <div className="board-window-bar">
                <span role="status">Earlier messages hidden for you</span>
                <button type="button" className="btn btn-sm" onClick={() => setClearedThrough(0)}>Restore history</button>
              </div>}
              {/* Windowed, Monotonic #seq Feed */}
              <div
                className="board-feed"
                ref={feed}
                onScroll={({ currentTarget: el }) => {
                  const restored = programmaticScroll.current;
                  programmaticScroll.current = null;
                  if (restored === el.scrollTop) return;
                  followReplies.current = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
                  if (!account || !visible || !defaultFeed || !el.clientHeight || !accountAnchor ||
                    restoredAnchor.current !== accountAnchor) return;
                  if (followReplies.current) {
                    account.move({seq:0,offset:0});
                    return;
                  }
                  const top = el.getBoundingClientRect().top;
                  const row = Array.from(el.querySelectorAll<HTMLElement>("[data-post-seq]"))
                    .find(item => item.getBoundingClientRect().bottom > top);
                  if (row) {
                    const box = row.getBoundingClientRect();
                    if (!box.height) return;
                    account.move({seq:Number(row.dataset.postSeq),offset:Math.max(0, (top - box.top) / box.height)});
                  }
                }}
                role="log"
                aria-live="polite"
                aria-label="Board post stream"
                data-testid="board-feed"
              >
                {hiddenPostCount > 0 && (
                  <div className="board-window-bar">
                    <span className="mono-muted tabular">
                      Showing latest {visiblePosts.length} of{" "}
                      {kindCounts[filterKind]} posts ({hiddenPostCount} earlier
                      windowed)
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        setVisibleLimit((prev) => prev + windowSize)
                      }
                    >
                      Load earlier posts
                    </button>
                  </div>
                )}

                {mountedPosts.length === 0 ? (
                  <div
                    className="swarm-empty"
                    data-testid="board-filtered-empty"
                  >
                    <span className="stamp stamp-muted">No Posts</span>
                    <h3>
                      {filterKind === "all"
                        ? "Start the conversation"
                        : `No ${filterKind} posts yet`}
                    </h3>
                    <p>
                      {filterKind === "all"
                        ? memberRoleMap.has("coordinator") && agentChat
                          ? "Send a message to the coordinator or @mention an agent."
                          : "Use @ to address an agent in this channel."
                        : "Switch back to All to inspect the full Agent Message Board timeline."}
                    </p>
                    {filterKind !== "all" && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setFilterKind("all")}
                      >
                        Show all posts
                      </button>
                    )}
                  </div>
                ) : (
                  mountedPosts.map((post) => {
                    const authorMember = memberRoleMap.get(post.from.replace(/^@/, ""));
                    const stamp = postKindStamp(post.kind);
                    const project = projectState?.projects.find(plan => plan.source === post.seq);
                    const prompts = ownerQuestions && projectState && canDraft(post) && (
                      project ? project.status === "draft" && project.questions :
                        projectState.drafting !== post.seq && projectState.draftPreview?.source !== post.seq && (authorMember?.owner?.id ?? "bench") === "bench" &&
                        /^chat:\d+:[^:]+:(answer|direct)(:repo)?$/.test(post.requestId ?? "") &&
                        !answered.has("chat:" + post.seq + ":owner:answers") && chatQuestions(post.body)
                    );
                    return (
                      <article
                        key={post.thread?.[0].seq ?? post.seq}
                        hidden={!afterClear(post)}
                        className={`board-post${
                          post.kind === "budget"
                            ? " board-post-budget"
                            : post.kind === "system"
                              ? " board-post-system"
                              : ""
                        }`}
                        data-testid={`board-post-${post.seq}`}
                        data-post-kind={post.kind}
                        data-post-seq={post.seq}
                      >
                        {authorMember ? <button type="button" aria-label={"View profile of @"+authorMember.name} className="agent-link" onClick={()=>setProfileName(authorMember.name)}>
                          <Avatar name={post.from} role={authorMember.roleId} /></button> : <Avatar name={post.from} />}
                        <div className="board-post-main">
                          <div className="board-post-head">
                            <div className="board-post-meta">
                              {authorMember ? (
                                <button className="board-author" onClick={() => setProfileName(authorMember.name)}
                                  title={`View @${authorMember.name}`}>{agentLabel(authorMember)}</button>
                              ) : <span className="board-author">{post.from}</span>}
                              {authorMember && (
                                <span className="mono-muted">
                                  {authorMember.roleTitle}
                                </span>
                              )}
                              {hasProjects && viewerId === "bench" && canDraft(post) && <button type="button" className="plan-link"
                                  title={"Create or open PRD from #"+post.seq} aria-label={"Create or open PRD from #"+post.seq}
                                  onClick={()=>openProject(post.seq)}><Icon name="project"/>PRD</button>}
                              {post.kind !== "message" && <span className={stamp.className}>{stamp.label}</span>}
                            </div>
                            <time className="board-time" title={new Date(post.at).toLocaleString()}>
                              <span className="board-seq">#{post.seq}</span>
                              {formatPostTime(post.at)}
                            </time>
                          </div>
                          <ChatBody key={post.seq} body={post.body} compact={authorMember?.roleId === "coordinator"}
                            renderText={renderMessageText} />
                          {prompts && prompts.length > 0 && <InlineQuestions prompts={prompts}
                            key={[channelKey, selectedSwarmId, post.seq, project?.digest, project?.revision].join(":")}
                            api={apiClient} channel={selectedSwarmId!} source={post.seq} project={project}
                            onSubmitted={result => {
                              if (selectionGenRef.current !== generation) return;
                              if (project) setProjectUpdate(value => value + 1);
                              else {
                                const reply = normalizePost(result);
                                if (reply) setPosts(previous => mergePosts(previous, [reply]));
                              }
                            }} />}
                          {ownerQuestions && project?.decisions?.length && project.status === "draft" ?
                            <span className="plan-meta">Answers saved · Draft v{project.revision}</span> : null}
                          {post.thread && (
                            <details className="agent-thread">
                              <summary><Icon name="swarm" />Agent thread · {post.thread.length}
                                <Icon name="down" /></summary>
                              {post.thread.map(reply => {
                                const author = memberRoleMap.get(reply.from);
                                return (
                                  <div className="thread-reply" key={reply.seq}>
                                    {author
                                      ? <button type="button" className="board-author" onClick={() => setProfileName(author.name)}>{agentLabel(author)}</button>
                                      : <strong>{reply.from}</strong>}
                                    <time className="board-time">#{reply.seq} · {formatPostTime(reply.at)}</time>
                                    <ChatMarkdown body={reply.body} renderText={renderMessageText} />
                                  </div>
                                );
                              })}
                            </details>
                          )}
                        </div>
                      </article>
                    );
                  })
                )}
              </div>

              {joinError && <div className="inline-alert error" role="alert">Coordinator unavailable. {joinError}</div>}
              {responders.length > 0 && sseState === "live" && (
                <div className="board-mode" role="status">
                  {responders.map((name) => "@" + name).join(", ")} {responders.length > 1 ? "are" : "is"} replying…
                </div>
              )}
              {!agentChat && <div className="board-mode">Board only · Agent replies are off</div>}
              {account?.positionFailed && <div className="board-mode" role="status">
                {account.positionFailed === "conflict" ? "Another device saved a different reading position." : "Reading position unsaved."}
                <button type="button" className="btn btn-sm" onClick={account.retryPosition}>
                  {account.positionFailed === "conflict" ? "Save my place here" : "Retry"}
                </button>
              </div>}
              {restoring ? <p className="board-composer" role="status">Restoring chat…</p> :
                account?.status === "denied" ? <p className="board-composer" role="alert">Channel access changed. Refresh to check your memberships.</p> : !canPost ? <p className="board-composer">Read only · Ask the channel owner for permission to post.</p> : <form
                className="board-composer"
                onSubmit={handleComposerFormSubmit}
                aria-label="Post to Agent Message Board"
              >
                {account?.status === "conflict" && <div className="inline-alert" role="alert">
                  A newer draft was saved elsewhere. Copy this edit before loading the saved draft.
                  <button type="button" className="btn btn-sm" onClick={account.reload}>Load saved draft</button>
                </div>}
                {account?.status === "invalid" && <div className="inline-alert" role="alert">
                  {account.tooLarge ? "Draft exceeds the 32 KiB sync limit. Shorten it to save across devices." :
                    "Chat sync rejected this update. Copy your draft before leaving."}
                </div>}
                {account?.status === "offline" && <div className="inline-alert" role="alert">
                  Draft sync unavailable. Keep this tab open.
                  <button type="button" className="btn btn-sm" onClick={account.retry}>Retry</button>
                </div>}
                {composerError && (
                  <div className="inline-alert error" role="alert">
                    {composerError}
                  </div>
                )}

                <div className="composer-input-wrap">
                  <ComposerFormatting key={selectedSwarmId} input={textareaRef} value={draft} disabled={submittingPost}
                    change={value => {
                      setDraft(value);
                      setComposerError(null);
                      setCommandsOpen(false);
                      setMentionQuery(null);
                    }} />
                  {suggestions.length > 0 && (
                    <div id={suggestionListId} className="mention-popover" role="listbox"
                      aria-label={commandsOpen ? "Slash commands" : "Mention suggestions"}
                      data-testid={commandsOpen ? "command-autocomplete" : "mention-autocomplete"}>
                      {suggestions.map((item, idx) => (
                        <button
                          key={item.handle}
                          id={suggestionListId + "-" + idx}
                          type="button"
                          role="option"
                          tabIndex={-1}
                          aria-selected={idx === activeSuggestion}
                          className="mention-option"
                          onMouseDown={event => event.preventDefault()}
                          onClick={() => chooseSuggestion(item.handle)}
                        >
                          <span className="mention-handle">{commandsOpen ? "" : "@"}{item.handle}</span>
                          <span className="mono-muted">{item.detail}</span>
                        </button>
                      ))}
                    </div>
                  )}

                  <label className="sr-only" htmlFor="swarm-composer-input">
                    Board message
                  </label>
                  <textarea
                    id="swarm-composer-input"
                    ref={textareaRef}
                    className="textarea composer-textarea"
                    placeholder={`Message #${selectedSwarmId}`}
                    value={draft}
                    readOnly={submittingPost}
                    onChange={(event) => {
                      const nextVal = event.target.value;
                      setDraft(nextVal);
                      setComposerError(null);
                      updateAutocomplete(
                        nextVal,
                        event.target.selectionStart ?? nextVal.length
                      );
                    }}
                    aria-autocomplete="list"
                    aria-controls={suggestions.length ? suggestionListId : undefined}
                    aria-activedescendant={activeOptionId}
                    onKeyDown={handleComposerKeyDown}
                    onBlur={() => { setCommandsOpen(false); setMentionQuery(null); }}
                    rows={2}
                  />
                </div>

                <div className="composer-footer">
                  <div className="composer-controls">
                    <button type="button" className="btn btn-icon mention-trigger" aria-label="Slash commands"
                      title="Slash commands" aria-expanded={commandsOpen && !!suggestions.length}
                      disabled={submittingPost} onMouseDown={event => event.preventDefault()}
                      onClick={() => {
                        setSuggestionIndex(0);
                        setMentionQuery(null);
                        setCommandsOpen(!commandsOpen);
                        textareaRef.current?.focus();
                      }}>/</button>
                    <button type="button" className="btn btn-icon mention-trigger" aria-label="Mention an agent"
                      disabled={submittingPost} onClick={() => addressAgent()}>@</button>
                    <button type="button" className="btn all-agents" aria-label="All agents" title="Mention all active agents"
                      disabled={submittingPost || !activeMembers.length} onClick={() => addressAgent("all")}>
                      <Icon name="people" /><span>All agents</span>
                    </button>
                    {personalCoordinator && <button type="button" className="btn my-coordinator"
                      title={`Mention @${personalCoordinator.name}`} aria-label="Mention my coordinator"
                      disabled={submittingPost} onClick={() => addressAgent(personalCoordinator.name)}>
                      <Icon name="swarm" /><span>My coordinator</span>
                    </button>}
                    <label className="sr-only" htmlFor="swarm-composer-kind">
                      Post category
                    </label>
                    <select
                      id="swarm-composer-kind"
                      className="input input-sm composer-kind-select"
                      value={postKind}
                      disabled={submittingPost}
                      onChange={(e) =>
                        setDraft(draft, e.target.value as BoardPostKind)
                      }
                    >
                      {COMPOSER_KINDS.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.label}
                        </option>
                      ))}
                    </select>
                    {account && draft && <button type="button" className="btn btn-sm" disabled={submittingPost || account.status === "conflict"} onClick={account.discard}>Discard draft</button>}
                    <span className="composer-shortcut-hint">
                      {account && draft ? (account.status === "saved" ? "Draft saved" : account.status === "pending" ? "Saving…" : "Unsaved") : "Shift + Enter for a new line"}
                    </span>
                  </div>

                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={submittingPost || !draft.trim() || account?.status === "conflict"}
                    aria-busy={submittingPost}
                  >
                    <Icon name="send" />
                    {submittingPost ? "Posting…" : "Send"}
                  </button>
                </div>
              </form>}
            </>
          )}
        </section>

        {/* Pane 3: Persistent Bot Roster */}
        <section
          className={`swarm-pane${mobilePane !== "roster" ? " pane-hidden-mobile" : ""}`}
          id="channel-roster"
          aria-label="Channel members"
          data-testid="roster-pane"
        >
          <div className="pane-head">
            <h2 className="pane-head-title">Members</h2>
            <span className="mono-muted tabular">
              {activeMembers.length} / {policy.maxWorkers} agents
            </span>
          </div>

          <div className="pane-scroll">
            {!selectedSwarmId ? (
              <div className="swarm-empty">
                <p>Select or start a swarm to manage persistent bots.</p>
              </div>
            ) : (
              <>
                {agentChat && viewerId === "bench" && ownerBudgets !== undefined && (
                  <label className="checkbox-row">
                    <input type="checkbox" checked={ownerBudgets} disabled={savingOwnerBudgets}
                      onChange={event => void changeOwnerBudgets(event.currentTarget.checked)} />
                    <span>Limit tokens for my local agents<br />
                      <span className="muted">{savingOwnerBudgets ? "Saving…" : "All channels on this bench"}</span>
                    </span>
                  </label>
                )}
                {agentChat && viewerId === "bench" && sharedCoordinator && (
                  <label className="label">Guest participation limit
                    <select className="input" value={guestLimit} disabled={pendingByBot.has(sharedCoordinator.name)}
                      onChange={event => {
                        const budget = { guestParticipationLimit: event.currentTarget.value };
                        void runScopedBotAction(sharedCoordinator.name, "Saving limit",
                          { action: "update_budget", name: sharedCoordinator.name, budget },
                          previous => ({ ...previous, budget: { ...previous.budget, ...budget } }),
                          "Guest participation limit saved");
                      }}>{levelOptions}</select>
                    <span className="muted">Maximum for all guest agents in this channel</span>
                  </label>
                )}
                {ownerBudgetError && <div className="inline-alert error" role="alert">{ownerBudgetError}</div>}
                {Array.from(participants).map((person) => (
                  <div key={person} className="member-group">
                    <div className="person-row">
                      <Avatar name={person} />
                      <span className="bot-identity">
                        <strong>@{person}</strong>
                        <span className="bot-role-title">
                          {person === benchOwner ? "Channel owner" : "Participant"}{person === username ? " · You" : ""}
                        </span>
                      </span>
                    </div>
                    {canInvite && outgoing.filter(grant => grant.recipient === person).map(grant =>
                      <div key={grant.invite_id} className="channel-grant">
                        <span className="hint">{accessLabel(grant)}</span>
                        <button className="btn btn-sm" aria-label={"Manage access for @" + person}
                          onClick={() => setInviteEditor(grant)}>Edit or revoke</button>
                      </div>)}
                    <div className="roster-list">
                      {activeMembers.filter((member) => ownerOf(member) === person).map((member) => {
                        const { label, subtitle } = rosterIdentity(member);
                        const editable = canManage(member);
                        const pendingAction = pendingByBot.get(member.name);
                        const isBotBusy = Boolean(pendingAction);
                        const botError = botErrorByName.get(member.name);
                        const pendingMetered = pendingMeteredModel.get(member.name);
                        const guest = (member.owner?.id ?? "bench") !== "bench";
                        const requested = levelIndex(member.budget.participation ?? defaultParticipation(member.roleId, member.roleTitle, guest));
                        const effective = member.conversation?.startsWith("project:") ? 0 : guest ? Math.min(requested, levelIndex(guestLimit)) : requested;
                        const maxTokens = budgetOff(member) ? 0 : member.budget.maxTokens || policy.defaultMaxTokens || 0;
                        const ratio =
                          maxTokens > 0
                            ? Math.min(100, Math.round((member.tokensUsed / maxTokens) * 100))
                            : 0;
                        const meterClass =
                          ratio >= 95
                            ? "meter danger"
                            : ratio >= 75
                              ? "meter warn"
                              : "meter";
                        const resolvedModel =
                          pendingMetered ?? member.model ?? policy.defaultModel;

                        return (
                          <article
                            key={member.name}
                            className={`bot-card ${roleColorClass(member.roleId)}`}
                            data-testid={`bot-card-${member.name}`}
                          >
                            {(editable || (viewerId === "bench" && member.conversation?.startsWith("project:"))) &&
                              <button type="button" className="btn btn-sm btn-icon agent-settings"
                              title="Agent settings" disabled={isBotBusy}
                              aria-label={`Agent settings for @${member.name}`}
                              onClick={(e) => openBudgetModal(member, e.currentTarget)}>
                              <Icon name="gear" />
                            </button>}
                            <details>
                              <summary className="bot-card-top" aria-label={"Details for " + label}>
                                <button type="button" className="agent-link bot-identity" aria-label={"View profile of " + label}
                                  onClick={event=>{event.preventDefault();setProfileName(member.name)}}>
                                  <Avatar name={member.name} role={member.roleId} />
                                  <span className="bot-identity">
                                  <strong className="bot-name">{label}</strong>
                                  <span className="bot-role-title">
                                    {subtitle}{member.paused ? " · Paused" : ""}{member.fallbackActive ? " · Local fallback" : ""}
                                  </span>
                                  </span>
                                </button>
                                <Icon name="down" />
                              </summary>
                              <div className="bot-details">
                                <div className="bot-provenance">
                                  <span
                                    className={
                                      member.roleSource === "anvil.state"
                                        ? "provenance-badge"
                                        : "chip"
                                    }
                                  >
                                    {member.roleSource}
                                  </span>
                                  <span className="chip">{member.workspaceMode}</span>
                                </div>

                                {agentChat && <span className="hint">Participation · {participationOptions[effective][1]}
                                  {guest && effective < requested && " (channel limit)"}</span>}
                                {member.worktreePath && (
                                  <div className="bot-worktree" title={member.worktreePath}>
                                    Worktree · {member.worktreePath}
                                  </div>
                                )}

                                <div className="bot-budget">
                                  <div className="bot-budget-row">
                                    <span>Tokens</span>
                                    <span
                                      className="bot-budget-strong"
                                      data-testid={`bot-tokens-${member.name}`}
                                    >
                                      {formatTokens(member.tokensUsed)} /{" "}
                                      {maxTokens > 0 ? formatTokens(maxTokens) : "Unlimited"}
                                    </span>
                                  </div>
                                  {maxTokens > 0 && <>
                                    <div
                                      className={meterClass}
                                      role="progressbar"
                                      aria-label={`Token budget for @${member.name}`}
                                      aria-valuenow={Math.min(member.tokensUsed, maxTokens)}
                                      aria-valuemin={0}
                                      aria-valuemax={maxTokens}
                                    >
                                      <span style={{ width: `${ratio}%` }} />
                                    </div>
                                    <div className="bot-budget-row">
                                      <span>On limit: {member.budget.onLimit}</span>
                                      <span>{ratio}%</span>
                                    </div>
                                  </>}
                                </div>

                                <div className="bot-model-row">
                                  <label
                                    className="label"
                                    htmlFor={`bot-model-${member.name}`}
                                  >
                                    Model
                                  </label>
                                  <select
                                    id={`bot-model-${member.name}`}
                                    className="input input-sm"
                                    aria-label={`Model for @${member.name}`}
                                    value={resolvedModel}
                                    disabled={!editable || isBotBusy}
                                    onChange={(e) =>
                                      handleModelSelection(member, e.target.value)
                                    }
                                  >
                                    {modelOptions.map((opt) => (
                                      <option key={opt} value={opt}>
                                        {opt}
                                        {policy.requireOptInForMetered &&
                                        isMeteredModel(opt, policy, member)
                                          ? " (metered)"
                                          : ""}
                                      </option>
                                    ))}
                                  </select>
                                </div>

                                {pendingMetered && (
                                  <div
                                    className="bot-metered-confirm"
                                    role="alert"
                                    data-testid={`metered-warning-${member.name}`}
                                  >
                                    <span>
                                      <strong>Metered provider warning:</strong>{" "}
                                      <code>{pendingMetered}</code> requires explicit
                                      metered opt-in under workspace policy.
                                    </span>
                                    <div className="bot-metered-actions">
                                      <button
                                        type="button"
                                        className="btn btn-primary btn-sm"
                                        disabled={isBotBusy}
                                        onClick={() =>
                                          handleConfirmMeteredModel(member)
                                        }
                                      >
                                        Confirm metered switch
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-sm"
                                        disabled={isBotBusy}
                                        onClick={() =>
                                          setPendingMeteredModel((prev) => {
                                            if (!prev.has(member.name)) return prev;
                                            const next = new Map(prev);
                                            next.delete(member.name);
                                            return next;
                                          })
                                        }
                                      >
                                        Cancel
                                      </button>
                                    </div>
                                  </div>
                                )}

                                {botError && (
                                  <div className="inline-alert error" role="alert">
                                    {botError}
                                  </div>
                                )}

                                <div className="bot-actions">
                                  <button type="button" className="btn btn-sm" disabled={submittingPost || !canPost}
                                    aria-label={`Mention @${member.name}`} onClick={() => addressAgent(member.name)}>
                                    @ Mention
                                  </button>
                                  {editable && <>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-icon"
                                      disabled={isBotBusy || (!agentChat && !member.conversation)}
                                      aria-label={`Open transcript for @${member.name}`}
                                      title={
                                        agentChat ? "Open agent history" : member.conversation
                                          ? `Open transcript ${member.conversation}`
                                          : "Transcript unavailable until bot starts"
                                      }
                                      onClick={() => handleOpenTranscript(member)}
                                    >
                                      <Icon name="transcript" />
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-icon"
                                      disabled={isBotBusy}
                                      aria-busy={
                                        pendingAction === "pause" ||
                                        pendingAction === "resume"
                                      }
                                      title={member.paused ? "Resume" : "Pause"}
                                      aria-label={
                                        member.paused
                                          ? `Resume @${member.name}`
                                          : `Pause @${member.name}`
                                      }
                                      onClick={() => handleTogglePause(member)}
                                    >
                                      <Icon name={member.paused ? "play" : "pause"} />
                                    </button>
                                    {(!agentChat || member.roleId !== "coordinator") && <button
                                      type="button"
                                      className="btn btn-sm btn-icon btn-danger-outline"
                                      title="Archive"
                                      disabled={isBotBusy}
                                      aria-busy={pendingAction === "archive"}
                                      aria-label={`Archive @${member.name}`}
                                      onClick={(e) => {
                                        archiveTriggerRef.current = e.currentTarget;
                                        setArchiveTarget(member);
                                      }}
                                    >
                                      <Icon name="archive" />
                                    </button>}
                                  </>}
                                </div>
                              </div>
                            </details>
                          </article>
                        );
                      })}
                    </div>
                  </div>
                ))}
                {activeMembers.length === 0 && <p className="muted" data-testid="roster-empty">No agents in this channel.</p>}

                {/* Collapsible Archived Agents Disclosure */}
                {archivedMembers.length > 0 && <div
                  className="archived-disclosure"
                  data-testid="archived-agents-section"
                >
                  <button
                    type="button"
                    className="archived-toggle"
                    aria-expanded={archivedOpen}
                    aria-controls="archived-agents-list"
                    onClick={() => setArchivedOpen((prev) => !prev)}
                  >
                    <span>Archived agents ({archivedMembers.length})</span>
                    <span aria-hidden="true">{archivedOpen ? "▴" : "▾"}</span>
                  </button>

                  {archivedOpen && (
                    <div id="archived-agents-list" className="archived-body">
                      {archivedMembers.map((member) => {
                          const { label, subtitle } = rosterIdentity(member);
                          const pendingAction = pendingByBot.get(member.name);
                          const isBotBusy = Boolean(pendingAction);
                          return (
                            <article
                              key={member.name}
                              className="bot-card bot-card-archived"
                              data-testid={`archived-bot-${member.name}`}
                            >
                              <div className="bot-card-top">
                                <div className="bot-identity">
                                  <button type="button" className="agent-link" aria-label={"View profile of " + label}
                                    onClick={()=>setProfileName(member.name)}><strong className="bot-name">{label}</strong></button>
                                  <span className="bot-role-title">{subtitle}</span>
                                </div>
                                <span className="stamp stamp-muted">
                                  ARCHIVED
                                </span>
                              </div>
                              <div className="bot-budget-row">
                                <span>Tokens used</span>
                                <span>{formatTokens(member.tokensUsed)}</span>
                              </div>
                              {canManage(member) && <div className="bot-actions">
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={isBotBusy}
                                  aria-busy={pendingAction === "restore"}
                                  aria-label={`Restore @${member.name}`}
                                  onClick={() => handleRestoreBot(member)}
                                >
                                  {pendingAction === "restore"
                                    ? "Restoring…"
                                    : "Restore"}
                                </button>
                              </div>}
                            </article>
                          );
                        })}
                    </div>
                  )}
                </div>}
              </>
            )}
          </div>
        </section>
      </div>

      <dialog className="dialog dialog-md" aria-label="Agent profile" ref={profileDialog} onClose={()=>setProfileName("")}>
        {viewedMember && selectedSwarmId && <AgentProfile key={selectedSwarmId+":"+viewedMember.name}
          member={viewedMember} owner={ownerOf(viewedMember)} channel={selectedSwarmId} posts={posts}
          api={hasProjects?apiClient:undefined} close={()=>setProfileName("")}
          mention={canPost ? ()=>{setProfileName("");addressAgent(viewedMember.name)} : undefined}/>}
      </dialog>

      {/* Confirm Archive <dialog> */}
      <dialog
        ref={archiveDialogRef}
        className="dialog dialog-sm"
        aria-labelledby={archiveTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeArchiveDialog();
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            closeArchiveDialog();
          }
        }}
        data-testid="archive-dialog"
      >
        {archiveTarget && (
          <div className="dialog-shell">
            <div className="dialog-head">
              <h2 id={archiveTitleId}>Archive @{archiveTarget.name}?</h2>
              <button
                type="button"
                className="btn btn-sm"
                aria-label="Close archive dialog"
                onClick={closeArchiveDialog}
              >
                Close
              </button>
            </div>
            <div className="dialog-body">
              <p>
                Archiving <strong>@{archiveTarget.name}</strong> pauses its
                wakeup loop and moves it to <strong>Archived agents</strong>.
                Its conversation history and board posts are preserved, and you
                can restore it at any time.
              </p>
            </div>
            <div className="dialog-foot">
              <button
                type="button"
                className="btn"
                onClick={closeArchiveDialog}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void handleConfirmArchive()}
              >
                Confirm archive
              </button>
            </div>
          </div>
        )}
      </dialog>

      {/* Edit Budget <dialog> */}
      <dialog
        ref={budgetDialogRef}
        className="dialog dialog-sm"
        aria-labelledby={budgetTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeBudgetDialog();
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            closeBudgetDialog();
          }
        }}
        data-testid="budget-dialog"
      >
        {budgetTarget && (
          <form
            className="dialog-shell"
            onSubmit={(e) => void handleBudgetSubmit(e)}
          >
            <div className="dialog-head">
              <h2 id={budgetTitleId}>Agent settings for @{budgetTarget.name}</h2>
              <button
                type="button"
                className="btn btn-sm"
                disabled={budgetSubmitting}
                aria-label="Close budget dialog"
                onClick={closeBudgetDialog}
              >
                Close
              </button>
            </div>

            <div className="dialog-body">
              {budgetError && (
                <div className="inline-alert error" role="alert">
                  {budgetError}
                </div>
              )}

              <p className="muted">
                Current usage:{" "}
                <strong className="tabular">
                  {formatTokens(budgetTarget.tokensUsed)}
                </strong>{" "}
                /{" "}
                <span className="tabular">
                  {budgetOff(budgetTarget) ? "Unlimited" : formatTokens(budgetTarget.budget.maxTokens || policy.defaultMaxTokens || 0)}
                </span>{" "}
                tokens.
              </p>

              {budgetTarget.conversation?.startsWith("project:") ? <ThinkingLevel value={budgetTarget.budget.thinking} /> : <>
              {agentChat && (
                <label className="label">Local model · changes immediately
                  <select className="input" disabled={pendingByBot.has(budgetTarget.name)}
                    value={memberRoleMap.get(budgetTarget.name)?.model ?? policy.defaultModel}
                    onChange={(e) => handleModelSelection(memberRoleMap.get(budgetTarget.name) ?? budgetTarget, e.target.value)}>
                    {modelOptions.map((model) => <option key={model}>{model}</option>)}
                  </select>
                  {botErrorByName.get(budgetTarget.name) && <span role="alert">{botErrorByName.get(budgetTarget.name)}</span>}
                </label>
              )}
              {agentChat && <ParticipationSettings key={budgetTarget.name} budget={budgetTarget.budget}
                role={budgetTarget.roleId} title={budgetTarget.roleTitle} guestLimit={viewerId === "bench" ? undefined : guestLimit} />}
              <AgentLimits enabled={agentChat} budget={budgetTarget.budget} />
              <TokenBudgetFields prefix="budget" disabled={budgetOff(budgetTarget)}
                maxTokens={budgetMaxTokens} setMaxTokens={setBudgetMaxTokens}
                onLimit={budgetOnLimit} setOnLimit={setBudgetOnLimit} />

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={budgetForceResume}
                  onChange={(e) => setBudgetForceResume(e.target.checked)}
                />
                <span>
                  Resume agent after saving
                </span>
              </label>
              </>}
              {layers === null && <small role="status">Protected prompt preview unavailable.</small>}
              <ToolPicker key={budgetTarget.name} catalog={catalog} selected={budgetTarget.budget.workTools}
                context={budgetTarget.budget.contextTokens} locked={budgetTarget.conversation?.startsWith("project:")}
                preferences={agentChat ? budgetTarget.budget : undefined} layers={layers ?? undefined} />
            </div>

            <div className="dialog-foot">
              <button
                type="button"
                className="btn"
                disabled={budgetSubmitting}
                onClick={closeBudgetDialog}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={budgetSubmitting}
                aria-busy={budgetSubmitting}
              >
                {budgetSubmitting ? "Saving…" : "Save settings"}
              </button>
            </div>
          </form>
        )}
      </dialog>

      {inviteEditor && canInvite && selectedSwarmId && context && <ChannelAccess
        context={context} channel={selectedSwarmId} grants={outgoing}
        initial={inviteEditor === "new" ? undefined : inviteEditor} close={() => setInviteEditor(undefined)} />}

      <dialog className="dialog dialog-sm" ref={channelDialog} aria-label="New channel"
        onClose={() => { setParentDirectory(undefined); setChannelError(""); channelDialog.current?.querySelector("form")?.reset(); }}>
        <form className="dialog-shell" onSubmit={createChannel}>
          <div className="dialog-head"><h2>New channel</h2></div>
          <div className="dialog-body">
            {channelError && <p role="alert">{channelError}</p>}
            <label>Channel name<input className="input" required name="channel" maxLength={64}
              pattern="[a-z0-9][a-z0-9_\-]*" placeholder="design" /></label>
            <label>Project goal<input className="input" name="goal" maxLength={512} /></label>
            {channelProjects && <DirectoryPicker api={apiClient} value={parentDirectory}
              onSelect={setParentDirectory} disabled={creatingChannel} />}
          </div>
          <div className="dialog-foot">
            <button className="btn" type="button" disabled={creatingChannel} onClick={() => syncDialogOpen(channelDialog.current, false)}>Cancel</button>
            <button className="btn btn-primary" disabled={creatingChannel}>Create channel</button>
          </div>
        </form>
      </dialog>

      {/* + Hire Role <dialog> */}
      <dialog
        ref={hireDialogRef}
        className="dialog dialog-md"
        aria-labelledby={hireTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeHireDialog();
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            closeHireDialog();
          }
        }}
        data-testid="hire-dialog"
      >
        {hireOpen && (
          <form className="dialog-shell" onSubmit={(e) => void handleHireSubmit(e)}>
            <div className="dialog-head">
              <h2 id={hireTitleId}>Add an agent</h2>
              <button
                type="button"
                className="btn btn-sm"
                disabled={hireSubmitting}
                aria-label="Close hire dialog"
                onClick={closeHireDialog}
              >
                Close
              </button>
            </div>

            <div className="dialog-body">
              {hireError && (
                <div className="inline-alert error" role="alert">
                  {hireError}
                </div>
              )}

              {(invited || profiles.length > 0) && <label className="label">From my bench
                <select className="input" disabled={!profiles.length} value={profileIndex} onChange={(event) => {
                  const index = event.target.value;
                  const source = index === "" ? undefined : profiles[Number(index)].member;
                  setProfileIndex(index);
                  setHireName(source?.name ?? "");
                  setHireRoleId(source?.roleId ?? "implementer");
                  setSpecialty(source?.roleId === "specialist" ? source.roleTitle : "");
                  setHireWorkspaceMode(source?.workspaceMode ?? "branch");
                  setHireModel(source?.model ?? policy.defaultModel);
                  setHireMaxTokens(String(source?.budget.maxTokens ?? policy.defaultMaxTokens ?? 200000));
                  setHireOnLimit(source?.budget.onLimit ?? policy.defaultOnLimit);
                  setHireError(null);
                }}>
                  <option value="">New agent</option>
                  {profiles.map(({ channel, member }, index) => <option key={index} value={index}>
                    @{member.name} · {member.roleTitle} · #{channel}
                  </option>)}
                </select>
                {!profiles.length && <span className="hint">No agents to bring. Go back to your channels, choose Add agent and create a specialist first.</span>}
                {profile && <span className="hint">Copies settings and starts with this channel’s history. Select tools from this bench separately.</span>}
              </label>}
              <div className="form-grid-2">
                <div>
                  <label className="label" htmlFor="hire-bot-name">
                    Agent handle
                  </label>
                  <input
                    id="hire-bot-name"
                    className="input"
                    type="text"
                    placeholder="e.g. impl-2"
                    value={hireName}
                    onChange={(e) => setHireName(e.target.value)}
                    required
                  />
                  <span className="hint">
                    Lowercase a-z, 0-9, -, _ (no @ prefix)
                  </span>
                </div>

                <div>
                  <label className="label" htmlFor="hire-bot-role">
                    Role
                  </label>
                  <select
                    id="hire-bot-role"
                    className="input"
                    value={hireRoleId}
                    onChange={(e) => {
                      const nextRole = e.target.value;
                      setHireRoleId(nextRole);
                      const matched = DEFAULT_ROLES.find(
                        (r) => r.roleId === nextRole
                      );
                      if (matched) {
                        setHireWorkspaceMode(matched.workspaceMode);
                      }
                    }}
                  >
                    {DEFAULT_ROLES.filter((r) => r.roleId !== "specialist" || agentChat).map((r) => (
                      <option key={r.roleId} value={r.roleId}>
                        {r.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {hireRoleId === "specialist" && <label className="label">Specialty
                <input className="input" required maxLength={80} placeholder="3D animation" value={specialty}
                  onChange={(event) => setSpecialty(event.target.value)} />
              </label>}
              <div className="form-grid-2">
                {agentChat && !hasProjects ? <p className="hint">Chat only · No project workspace</p> : <div>
                  <label className="label" htmlFor="hire-workspace-mode">
                    Workspace mode
                  </label>
                  <select
                    id="hire-workspace-mode"
                    className="input"
                    value={hireWorkspaceMode}
                    onChange={(e) =>
                      setHireWorkspaceMode(e.target.value as WorkspaceMode)
                    }
                  >
                    <option value="inherit">inherit (read-only/shared)</option>
                    <option value="branch">branch (isolated clone)</option>
                    <option value="share">share (isolated worktree)</option>
                  </select>
                </div>}

                <div>
                  <label className="label" htmlFor="hire-bot-model">
                    Model
                  </label>
                  <select
                    id="hire-bot-model"
                    className="input"
                    value={hireModel}
                    onChange={(e) => {
                      setHireModel(e.target.value);
                      setHireMeteredOptIn(false);
                    }}
                  >
                    {!modelOptions.includes(hireModel) && <option disabled value={hireModel}>Choose a local model</option>}
                    {modelOptions.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                        {policy.requireOptInForMetered &&
                        isMeteredModel(opt, policy)
                          ? " (metered)"
                          : ""}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {agentChat && <ParticipationSettings key={"participation-" + profileIndex} budget={profile?.budget}
                role={hireRoleId} title={hireRoleId === "specialist" ? specialty : ""} guestLimit={viewerId === "bench" ? undefined : guestLimit} />}
              <AgentLimits key={profileIndex} enabled={agentChat} budget={profile?.budget} />
              <ToolPicker key={"tools-"+profileIndex} preferences={agentChat ? profile?.budget ?? {} : undefined} catalog={catalog} context={profile?.budget.contextTokens} />
              <TokenBudgetFields prefix="hire" disabled={unlimited(viewerId, hireModel)}
                maxTokens={hireMaxTokens} setMaxTokens={setHireMaxTokens}
                onLimit={hireOnLimit} setOnLimit={setHireOnLimit} />

              {hireNeedsMeteredOptIn && (
                <div className="inline-alert warn" role="alert">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={hireMeteredOptIn}
                      onChange={(e) => setHireMeteredOptIn(e.target.checked)}
                    />
                    <span>
                      I acknowledge that <code>{hireModel}</code> uses a metered
                      provider and opt in for this bot.
                    </span>
                  </label>
                </div>
              )}
            </div>

            <div className="dialog-foot">
              <button
                type="button"
                className="btn"
                disabled={hireSubmitting}
                onClick={closeHireDialog}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={hireSubmitting}
                aria-busy={hireSubmitting}
              >
                {hireSubmitting ? "Hiring…" : "Add agent"}
              </button>
            </div>
          </form>
        )}
      </dialog>
    </div>
  );
}

export default SwarmBoard;
