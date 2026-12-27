import {
  Fragment,
  useCallback,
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
  type MutateSwarmMemberRequest,
  type RuntimeBridgeMessage,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import type { ToastKind } from "../components/Shell";
import { StatePanel } from "./StatePanel";
import "./SwarmBoard.css";

export type WorkspaceMode = "inherit" | "branch" | "share";
export type BudgetLimitAction = "pause" | "fallback-local";
export type SwarmStatus = "active" | "paused" | "completed";
export type BoardFilterKind = "all" | BoardPostKind;

export interface RoleBudget {
  allowedProviders: string[];
  maxTokens: number;
  onLimit: BudgetLimitAction;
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
  { roleId: "prd-lead", label: "PRD Lead (prd-lead)", workspaceMode: "inherit" },
  { roleId: "implementer", label: "Implementer (implementer)", workspaceMode: "branch" },
  { roleId: "verifier", label: "Verifier (verifier)", workspaceMode: "inherit" },
  { roleId: "monitor", label: "Monitor (monitor)", workspaceMode: "inherit" },
];

const SAFE_MEMBER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const RESERVED_BOT_HANDLES = new Set(["all"]);
const MENTION_SCAN_REGEX = /@([a-z0-9][a-z0-9_-]{0,31})/g;
const PRECEDING_EMAIL_CHAR = /[A-Za-z0-9._%+@-]/;
const TRAILING_HANDLE_CHAR = /[A-Za-z0-9_@-]/;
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

function hasValidPolicyField(rec: Record<string, unknown>): boolean {
  if (typeof rec.defaultModel === "string" && rec.defaultModel.trim().length > 0) {
    return true;
  }
  if (
    Array.isArray(rec.allowedProviders) &&
    rec.allowedProviders.some((p) => typeof p === "string" && p.trim().length > 0)
  ) {
    return true;
  }
  if (Array.isArray(rec.meteredProviders)) {
    return true;
  }
  if (typeof rec.requireOptInForMetered === "boolean") {
    return true;
  }
  if (
    typeof rec.maxWorkers === "number" &&
    Number.isFinite(rec.maxWorkers) &&
    rec.maxWorkers >= 1
  ) {
    return true;
  }
  if (isValidOnLimit(rec.defaultOnLimit)) {
    return true;
  }
  if (
    typeof rec.defaultMaxTokens === "number" &&
    Number.isFinite(rec.defaultMaxTokens) &&
    rec.defaultMaxTokens >= 0
  ) {
    return true;
  }
  return false;
}

function normalizePolicy(
  raw: unknown,
  fallback: PolicyConfig = DEFAULT_POLICY
): PolicyConfig {
  const rec = asRecord(raw);
  if (!rec) return { ...fallback };

  const defaultModel =
    typeof rec.defaultModel === "string" && rec.defaultModel.trim()
      ? rec.defaultModel.trim()
      : fallback.defaultModel;

  const allowedProviders = Array.isArray(rec.allowedProviders)
    ? rec.allowedProviders.filter((p): p is string => typeof p === "string" && p.trim().length > 0)
    : fallback.allowedProviders;

  const meteredProviders = Array.isArray(rec.meteredProviders)
    ? rec.meteredProviders.filter((p): p is string => typeof p === "string" && p.trim().length > 0)
    : fallback.meteredProviders;

  const requireOptInForMetered =
    typeof rec.requireOptInForMetered === "boolean"
      ? rec.requireOptInForMetered
      : fallback.requireOptInForMetered;

  const maxWorkers =
    typeof rec.maxWorkers === "number" && Number.isFinite(rec.maxWorkers) && rec.maxWorkers >= 1
      ? Math.trunc(rec.maxWorkers)
      : fallback.maxWorkers;

  const defaultOnLimit = isValidOnLimit(rec.defaultOnLimit)
    ? rec.defaultOnLimit
    : fallback.defaultOnLimit;

  const defaultMaxTokens =
    typeof rec.defaultMaxTokens === "number" && Number.isFinite(rec.defaultMaxTokens) && rec.defaultMaxTokens >= 0
      ? Math.trunc(rec.defaultMaxTokens)
      : fallback.defaultMaxTokens;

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

  return {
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

interface MentionSpan {
  start: number;
  end: number;
  handle: string;
  token: string;
}

function scanMentionSpans(body: string): MentionSpan[] {
  if (typeof body !== "string" || body.length === 0) {
    return [];
  }
  const spans: MentionSpan[] = [];
  MENTION_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = MENTION_SCAN_REGEX.exec(body)) !== null) {
    const startIndex = match.index;
    const token = match[0];
    const handle = match[1];
    const endIndex = startIndex + token.length;

    if (startIndex > 0) {
      const prevChar = body[startIndex - 1];
      if (PRECEDING_EMAIL_CHAR.test(prevChar)) {
        continue;
      }
    }

    if (endIndex < body.length) {
      const nextChar = body[endIndex];
      if (TRAILING_HANDLE_CHAR.test(nextChar)) {
        continue;
      }
    }

    spans.push({ start: startIndex, end: endIndex, handle, token });
  }
  return spans;
}

/**
 * Exact port of `adapters/pi-roam/swarm/mentions.ts` case-sensitive `@mention`
 * extractor so UI highlighting matches backend wakeup semantics 1:1.
 */
export function extractMentions(body: string): string[] {
  const seen = new Set<string>();
  const mentions: string[] = [];
  for (const span of scanMentionSpans(body)) {
    if (!seen.has(span.handle)) {
      seen.add(span.handle);
      mentions.push(span.handle);
    }
  }
  return mentions;
}

/**
 * Pure React text rendering for board post bodies with XSS-safe `@mention`
 * highlighting using React text nodes only (zero raw HTML injection) and exact
 * backend case-sensitive boundary matching.
 */
export function renderSafePostBody(body: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let lastIndex = 0;
  let keyIdx = 0;

  for (const span of scanMentionSpans(body)) {
    if (span.start > lastIndex) {
      nodes.push(
        <Fragment key={`t-${keyIdx++}`}>
          {body.slice(lastIndex, span.start)}
        </Fragment>
      );
    }
    nodes.push(
      <mark key={`m-${keyIdx++}`} className="board-mention">
        {span.token}
      </mark>
    );
    lastIndex = span.end;
  }

  if (lastIndex < body.length) {
    nodes.push(
      <Fragment key={`t-${keyIdx++}`}>{body.slice(lastIndex)}</Fragment>
    );
  }
  return nodes;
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

function formatPostTime(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  const date = new Date(ms);
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}Z`;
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
  const scopedBenchId = context?.activeBenchId ?? null;
  const apiClient = useMemo(
    () => (scopedBenchId ? baseApiClient.forBench(scopedBenchId) : baseApiClient),
    [baseApiClient, scopedBenchId]
  );
  const bench = benchProp ?? context?.bench ?? null;
  const notify = notifyProp ?? context?.notify;
  const resolvedRuntimeOrigin = parseOrigin(
    runtimeOriginProp ?? bench?.runtime?.ui?.embed_url
  );
  const sseFetch: typeof fetch = fetchImpl ?? defaultSseFetch;

  // Core swarm state
  const [swarms, setSwarms] = useState<SwarmSummary[]>([]);
  const [swarmsApiClient, setSwarmsApiClient] = useState<AnvilApiClient | null>(null);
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
  const [sseState, setSseState] = useState<SseState>("offline");
  const [sseBanner, setSseBanner] = useState<string | null>(null);

  // Mobile pane navigation & state-panel summary badge
  const [mobilePane, setMobilePane] = useState<MobilePane>("board");
  const [stateSummary, setStateSummary] = useState({ prdCount: 0, conflictCount: 0 });

  // Board filter & windowed view
  const [filterKind, setFilterKind] = useState<BoardFilterKind>("all");
  const [moreOpen, setMoreOpen] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(windowSize);
  const moreWrapRef = useRef<HTMLDivElement | null>(null);
  const moreButtonRef = useRef<HTMLButtonElement | null>(null);
  const filterTabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const mobileTabRefs = useRef<Record<MobilePane, HTMLButtonElement | null>>({
    state: null,
    board: null,
    roster: null,
  });

  // Composer state + deterministic idempotency key bound to (swarmId, body, kind)
  const [draft, setDraft] = useState("");
  const [postKind, setPostKind] = useState<BoardPostKind>("message");
  const [submittingPost, setSubmittingPost] = useState(false);
  const [composerError, setComposerError] = useState<string | null>(null);
  const draftRequestMetaRef = useRef<{
    swarmId: string;
    body: string;
    kind: BoardPostKind;
    requestId: string;
  } | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  // Inline @mention autocomplete
  const [mentionQuery, setMentionQuery] = useState<string | null>(null);
  const [mentionStartIndex, setMentionStartIndex] = useState<number>(-1);
  const [mentionIndex, setMentionIndex] = useState(0);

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
    setSwarmsApiClient(null);
    setSelectedSwarmId(null);
    setPosts([]);
    setMembers([]);
    setGoal("");
    setSwarmStatus("active");
    setPolicy(DEFAULT_POLICY);
    lastPostSeqRef.current = 0;
    lastEventIdRef.current = null;
  }, [apiClient]);

  // Load swarm list
  useEffect(() => {
    const controller = new AbortController();
    setLoadingSwarms(true);
    setSwarmError(null);

    void apiClient
      .listSwarms<unknown>(controller.signal)
      .then((raw) => {
        if (controller.signal.aborted) return;
        const list = normalizeSwarms(raw);
        setSwarms(list);
        setSwarmsApiClient(apiClient);
        setSelectedSwarmId((prev) => {
          if (prev && list.some((s) => s.id === prev)) return prev;
          return list[0]?.id ?? null;
        });
      })
      .catch((err) => {
        if (isAbortError(err) || controller.signal.aborted) return;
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
  }, [apiClient, reloadTick]);

  const activeSwarm = useMemo(
    () =>
      swarmsApiClient === apiClient
        ? (swarms.find((s) => s.id === selectedSwarmId) ?? null)
        : null,
    [swarms, swarmsApiClient, apiClient, selectedSwarmId]
  );

  // Reset swarm-scoped transient UI state whenever apiClient (bench) or selectedSwarmId changes
  useEffect(() => {
    selectionGenRef.current += 1;
    setDraft("");
    setPostKind("message");
    setSubmittingPost(false);
    setComposerError(null);
    draftRequestMetaRef.current = null;
    setMentionQuery(null);
    setMentionStartIndex(-1);
    setMentionIndex(0);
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
        const policyCandidate = asRecord(rec.policy) ?? rec;
        if (hasValidPolicyField(policyCandidate)) {
          effectivePolicy = normalizePolicy(policyCandidate, effectivePolicy);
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

  const modelOptions = useMemo(() => {
    const set = new Set<string>();
    if (policy.defaultModel) set.add(policy.defaultModel);
    for (const m of availableModelsProp ?? []) set.add(m);
    for (const m of activeSwarm?.availableModels ?? []) set.add(m);
    for (const member of members) {
      if (member.model) set.add(member.model);
    }
    return Array.from(set);
  }, [policy.defaultModel, availableModelsProp, activeSwarm, members]);

  // Post counts per kind
  const kindCounts = useMemo(() => {
    const counts: Record<BoardFilterKind, number> = {
      all: posts.length,
      message: 0,
      brief: 0,
      decision: 0,
      review: 0,
      budget: 0,
      system: 0,
    };
    for (const post of posts) {
      counts[post.kind] += 1;
    }
    return counts;
  }, [posts]);

  const filteredPosts = useMemo(() => {
    if (filterKind === "all") return posts;
    return posts.filter((p) => p.kind === filterKind);
  }, [posts, filterKind]);

  const hiddenPostCount = Math.max(0, filteredPosts.length - visibleLimit);
  const visiblePosts = useMemo(
    () =>
      hiddenPostCount > 0
        ? filteredPosts.slice(filteredPosts.length - visibleLimit)
        : filteredPosts,
    [filteredPosts, hiddenPostCount, visibleLimit]
  );

  const activeMoreFilter = MORE_FILTER_KINDS.find((k) => k.id === filterKind);

  // @mention autocomplete candidates (active members + @all + @coordinator)
  const mentionCandidates = useMemo(() => {
    const list: Array<{ handle: string; detail: string }> = [
      ...activeMembers.map((m) => ({
        handle: m.name,
        detail: m.roleTitle,
      })),
      { handle: "coordinator", detail: "Swarm coordinator" },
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

  const updateMentionAutocomplete = (value: string, caret: number) => {
    const beforeCaret = value.slice(0, caret);
    const match = ACTIVE_MENTION_QUERY_RE.exec(beforeCaret);
    if (!match) {
      setMentionQuery(null);
      setMentionStartIndex(-1);
      setMentionIndex(0);
      return;
    }
    const query = match[1] ?? "";
    const atPos = beforeCaret.length - query.length - 1;
    setMentionQuery(query);
    setMentionStartIndex(atPos);
    setMentionIndex(0);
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
    setMentionIndex(0);

    const nextCaret = before.length + inserted.length;
    window.requestAnimationFrame(() => {
      if (textareaRef.current) {
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(nextCaret, nextCaret);
      }
    });
  };

  // Composer submit with deterministic request_id reused ONLY on identical retry
  // Guarded by monotonic selectionGenRef + postOpSeqRef so A -> B -> A switches
  // cannot allow a stale POST response to wipe a newer draft on swarm A.
  const submitBoardPost = async () => {
    const targetSwarmId = selectedSwarmId;
    if (!targetSwarmId || submittingPost) return;
    const trimmed = draft.trim();
    if (!trimmed) {
      setComposerError("Enter a message before posting to the board.");
      return;
    }

    const expectedGen = selectionGenRef.current;
    const opSeq = ++postOpSeqRef.current;
    const isCurrentOp = () =>
      selectionGenRef.current === expectedGen &&
      postOpSeqRef.current === opSeq &&
      activeSwarmIdRef.current === targetSwarmId;

    const existingMeta = draftRequestMetaRef.current;
    const requestId =
      existingMeta &&
      existingMeta.swarmId === targetSwarmId &&
      existingMeta.body === trimmed &&
      existingMeta.kind === postKind
        ? existingMeta.requestId
        : generateRequestId("post");

    draftRequestMetaRef.current = {
      swarmId: targetSwarmId,
      body: trimmed,
      kind: postKind,
      requestId,
    };

    setSubmittingPost(true);
    setComposerError(null);

    try {
      const res = await apiClient.postBoardMessage<unknown>(targetSwarmId, {
        body: trimmed,
        kind: postKind,
        request_id: requestId,
      });

      if (!isCurrentOp()) return;

      // Merge returned post locally WITHOUT advancing the SSE resume cursor so
      // intervening events created during SSE backoff are never skipped.
      const returnedPost = normalizePost(res);
      if (returnedPost) {
        setPosts((prev) => mergePosts(prev, [returnedPost]));
      }

      // Clear draft & rotate request_id only after confirmed success for this exact op.
      setDraft("");
      draftRequestMetaRef.current = null;
      setMentionQuery(null);
      setMentionStartIndex(-1);
    } catch (err) {
      if (!isCurrentOp()) return;
      // Keep draftRequestMetaRef intact for identical retries; edits mint a fresh ID.
      const msg =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to post to the board. Retry to send with the same request ID.";
      setComposerError(msg);
      notify?.(msg, "error");
    } finally {
      if (isCurrentOp()) {
        setSubmittingPost(false);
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
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      setMentionQuery(null);
      void submitBoardPost();
      return;
    }

    if (mentionQuery !== null && mentionCandidates.length > 0) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setMentionIndex((prev) => (prev + 1) % mentionCandidates.length);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        setMentionIndex(
          (prev) => (prev - 1 + mentionCandidates.length) % mentionCandidates.length
        );
      } else if (event.key === "Enter" || event.key === "Tab") {
        event.preventDefault();
        const chosen = mentionCandidates[mentionIndex] ?? mentionCandidates[0];
        if (chosen) {
          applyMentionCandidate(chosen.handle);
        }
      } else if (event.key === "Escape") {
        event.preventDefault();
        setMentionQuery(null);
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

    const parsedMaxTokens = Number.parseInt(budgetMaxTokens.trim(), 10);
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
          allowedProviders: target.budget.allowedProviders,
          maxTokens: parsedMaxTokens,
          onLimit: budgetOnLimit,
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

      if (
        budgetForceResume &&
        (returnedMember ? returnedMember.paused === true : target.paused)
      ) {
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
                    onLimit: budgetOnLimit,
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
          : `Updated budget for @${target.name}.`,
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
    if (!targetSwarmId || hireSubmitting) return;

    const cleanName = hireName.trim().toLowerCase();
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

    const parsedMaxTokens = Number.parseInt(hireMaxTokens.trim(), 10);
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
        workspaceMode: hireWorkspaceMode,
        model: hireModel.trim() || policy.defaultModel,
        budget: {
          allowedProviders: policy.allowedProviders,
          maxTokens: parsedMaxTokens,
          onLimit: hireOnLimit,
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
          workspaceMode: hireWorkspaceMode,
          worktreePath: null,
          model: hireModel.trim() || policy.defaultModel,
          budget: {
            allowedProviders: policy.allowedProviders,
            maxTokens: parsedMaxTokens,
            onLimit: hireOnLimit,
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
      notify?.(`Hired @${cleanName} (${hireRoleId}).`, "ok");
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

  return (
    <div className="swarm-room" data-testid="swarm-control-room">
      <header className="swarm-room-header">
        <div className="swarm-room-title-wrap">
          <div className="swarm-room-title-row">
            <h1>State &amp; Swarm Control Room</h1>
            {selectedSwarmId && (
              <span
                className={
                  swarmStatus === "paused"
                    ? "stamp stamp-amber"
                    : swarmStatus === "completed"
                      ? "stamp stamp-cobalt"
                      : "stamp"
                }
              >
                {swarmStatus.toUpperCase()}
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
                    ? "Live SSE"
                    : sseState === "reconnecting"
                      ? "Reconnecting"
                      : sseState === "connecting"
                        ? "Connecting"
                        : "Offline"}
                </span>
              </span>
            )}
          </div>
          <p className="swarm-room-goal">
            {goal ||
              "Direct anvil-rs PRDs, task waves, persistent bot roster, and live Agent Message Board."}
          </p>
        </div>

        <div
          className="swarm-room-actions"
          role="toolbar"
          aria-label="Swarm actions"
        >
          {swarms.length > 1 && (
            <label className="swarm-select-wrap">
              <span className="sr-only">Active swarm board</span>
              <select
                className="input input-sm swarm-select"
                aria-label="Select swarm board"
                value={selectedSwarmId ?? ""}
                onChange={(e) => setSelectedSwarmId(e.target.value)}
              >
                {swarms.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.id} ({s.status})
                  </option>
                ))}
              </select>
            </label>
          )}
          <button
            type="button"
            className="btn btn-sm"
            disabled={!selectedSwarmId || exportingReplay}
            aria-busy={exportingReplay}
            onClick={() => void handleExportReplay()}
          >
            {exportingReplay ? "Exporting…" : "Export replay"}
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!selectedSwarmId}
            onClick={(e) => openHireModal(e.currentTarget)}
          >
            + Hire role
          </button>
        </div>
      </header>

      {/* Mobile / Tablet Pane Switcher */}
      <nav
        className="swarm-pane-tabs"
        aria-label="Control Room panes"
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
          <span>PRDs &amp; Waves</span>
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
          <span>Board</span>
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
          <span>Bots</span>
          <span className="tab-count tabular">{activeMembers.length}</span>
        </button>
      </nav>

      {/* 3-Pane Workbench Grid */}
      <div className="swarm-grid">
        {/* Pane 1: anvil-rs PRDs & Task Waves */}
        <div
          className={`swarm-pane${mobilePane !== "state" ? " pane-hidden-mobile" : ""}`}
        >
          <StatePanel
            api={apiClient}
            benchId={scopedBenchId}
            onFocusWorktree={handleFocusWorktree}
            onSummaryChange={setStateSummary}
          />
        </div>

        {/* Pane 2: Agent Message Board */}
        <section
          className={`swarm-pane${mobilePane !== "board" ? " pane-hidden-mobile" : ""}`}
          aria-label="Agent Message Board"
          data-testid="board-pane"
        >
          <div className="pane-head">
            <h2 className="pane-head-title">Agent Message Board</h2>
            <span className="mono-muted tabular">
              {selectedSwarmId ? `${posts.length} posts · ${selectedSwarmId}` : "No board selected"}
            </span>
          </div>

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
          ) : loadingSwarms && !selectedSwarmId ? (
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

              {/* Windowed, Monotonic #seq Feed */}
              <div
                className="board-feed"
                role="log"
                aria-live="polite"
                aria-label="Board post stream"
                data-testid="board-feed"
              >
                {hiddenPostCount > 0 && (
                  <div className="board-window-bar">
                    <span className="mono-muted tabular">
                      Showing latest {visiblePosts.length} of{" "}
                      {filteredPosts.length} posts ({hiddenPostCount} earlier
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

                {visiblePosts.length === 0 ? (
                  <div
                    className="swarm-empty"
                    data-testid="board-filtered-empty"
                  >
                    <span className="stamp stamp-muted">No Posts</span>
                    <h3>
                      {filterKind === "all"
                        ? "Board is ready for your first post"
                        : `No ${filterKind} posts yet`}
                    </h3>
                    <p>
                      {filterKind === "all"
                        ? "Send a brief or @mention a persistent bot below to wake it on the board."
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
                  visiblePosts.map((post) => {
                    const stamp = postKindStamp(post.kind);
                    const authorMember = memberRoleMap.get(post.from);
                    return (
                      <article
                        key={post.seq}
                        className={`board-post${
                          post.kind === "budget"
                            ? " board-post-budget"
                            : post.kind === "system"
                              ? " board-post-system"
                              : ""
                        }`}
                        data-testid={`board-post-${post.seq}`}
                        data-post-kind={post.kind}
                      >
                        <div className="board-seq">#{post.seq}</div>
                        <div className="board-post-main">
                          <div className="board-post-head">
                            <div className="board-post-meta">
                              <span className="board-author">
                                {post.from.startsWith("@")
                                  ? post.from
                                  : `@${post.from}`}
                              </span>
                              {authorMember && (
                                <span className="mono-muted">
                                  {authorMember.roleTitle}
                                </span>
                              )}
                              <span className={stamp.className}>
                                {stamp.label}
                              </span>
                            </div>
                            <time className="board-time">
                              {formatPostTime(post.at)}
                            </time>
                          </div>
                          <p className="board-body">
                            {renderSafePostBody(post.body)}
                          </p>
                        </div>
                      </article>
                    );
                  })
                )}
              </div>

              {/* Board Composer Form */}
              <form
                className="board-composer"
                onSubmit={handleComposerFormSubmit}
                aria-label="Post to Agent Message Board"
              >
                {composerError && (
                  <div className="inline-alert error" role="alert">
                    {composerError}
                  </div>
                )}

                <div className="composer-input-wrap">
                  {mentionQuery !== null && mentionCandidates.length > 0 && (
                    <div
                      className="mention-popover"
                      role="listbox"
                      aria-label="Mention suggestions"
                      data-testid="mention-autocomplete"
                    >
                      {mentionCandidates.map((item, idx) => (
                        <button
                          key={item.handle}
                          type="button"
                          role="option"
                          aria-selected={idx === mentionIndex}
                          className="mention-option"
                          onMouseDown={(e) => {
                            e.preventDefault();
                            applyMentionCandidate(item.handle);
                          }}
                        >
                          <span className="mention-handle">@{item.handle}</span>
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
                    placeholder="Coordinate on the board… Type @ to mention a bot, @coordinator, or @all"
                    value={draft}
                    disabled={submittingPost}
                    onChange={(event) => {
                      const nextVal = event.target.value;
                      setDraft(nextVal);
                      setComposerError(null);
                      if (!nextVal.trim()) {
                        draftRequestMetaRef.current = null;
                      }
                      updateMentionAutocomplete(
                        nextVal,
                        event.target.selectionStart ?? nextVal.length
                      );
                    }}
                    onKeyDown={handleComposerKeyDown}
                    rows={2}
                  />
                </div>

                <div className="composer-footer">
                  <div className="composer-controls">
                    <label className="sr-only" htmlFor="swarm-composer-kind">
                      Post category
                    </label>
                    <select
                      id="swarm-composer-kind"
                      className="input input-sm composer-kind-select"
                      value={postKind}
                      disabled={submittingPost}
                      onChange={(e) =>
                        setPostKind(e.target.value as BoardPostKind)
                      }
                    >
                      {COMPOSER_KINDS.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.label}
                        </option>
                      ))}
                    </select>
                    <span className="composer-shortcut-hint">
                      ⌘/Ctrl+Enter to send
                    </span>
                  </div>

                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={submittingPost || !draft.trim()}
                    aria-busy={submittingPost}
                  >
                    {submittingPost ? "Posting…" : "Post to board"}
                  </button>
                </div>
              </form>
            </>
          )}
        </section>

        {/* Pane 3: Persistent Bot Roster */}
        <section
          className={`swarm-pane${mobilePane !== "roster" ? " pane-hidden-mobile" : ""}`}
          aria-label="Persistent Bot Roster"
          data-testid="roster-pane"
        >
          <div className="pane-head">
            <h2 className="pane-head-title">Persistent Bot Roster</h2>
            <span className="mono-muted tabular">
              {activeMembers.length} / {policy.maxWorkers} active
            </span>
          </div>

          <div className="pane-scroll">
            {!selectedSwarmId ? (
              <div className="swarm-empty">
                <p>Select or start a swarm to manage persistent bots.</p>
              </div>
            ) : (
              <>
                {activeMembers.length === 0 ? (
                  <div className="swarm-empty" data-testid="roster-empty">
                    <span className="stamp stamp-muted">No Active Bots</span>
                    <h3>No active bots enrolled</h3>
                    <p>
                      Hire a persistent role such as @prd-lead, @impl-1, or
                      @verifier to begin coordinating on the board.
                    </p>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={(e) => openHireModal(e.currentTarget)}
                    >
                      + Hire role
                    </button>
                  </div>
                ) : (
                  <div className="roster-list">
                    {activeMembers.map((member) => {
                      const pendingAction = pendingByBot.get(member.name);
                      const isBotBusy = Boolean(pendingAction);
                      const botError = botErrorByName.get(member.name);
                      const pendingMetered = pendingMeteredModel.get(member.name);
                      const maxTokens = member.budget.maxTokens;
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
                          <div className="bot-card-top">
                            <div className="bot-identity">
                              <span className="bot-name">@{member.name}</span>
                              <span className="bot-role-title">
                                {member.roleTitle}
                              </span>
                            </div>
                            <div className="bot-stamps">
                              {member.paused ? (
                                <span className="stamp stamp-amber">PAUSED</span>
                              ) : (
                                <span className="stamp">ACTIVE</span>
                              )}
                              {member.fallbackActive && (
                                <span className="stamp stamp-amber">
                                  FALLBACK LOCAL
                                </span>
                              )}
                            </div>
                          </div>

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

                          {member.worktreePath && (
                            <div className="bot-worktree">
                              wt: {member.worktreePath}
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
                                {maxTokens > 0
                                  ? formatTokens(maxTokens)
                                  : "policy"}
                              </span>
                            </div>
                            <div
                              className={meterClass}
                              role="progressbar"
                              aria-label={`Token budget for @${member.name}`}
                              aria-valuenow={member.tokensUsed}
                              aria-valuemin={0}
                              aria-valuemax={maxTokens || 1}
                            >
                              <span style={{ width: `${ratio}%` }} />
                            </div>
                            <div className="bot-budget-row">
                              <span>On limit: {member.budget.onLimit}</span>
                              <span>{ratio}%</span>
                            </div>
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
                              disabled={isBotBusy}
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
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={isBotBusy || !member.conversation}
                              aria-label={`Open transcript for @${member.name}`}
                              title={
                                member.conversation
                                  ? `Open transcript ${member.conversation}`
                                  : "Transcript unavailable until bot starts"
                              }
                              onClick={() => handleOpenTranscript(member)}
                            >
                              Open transcript
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={isBotBusy}
                              aria-busy={
                                pendingAction === "pause" ||
                                pendingAction === "resume"
                              }
                              aria-label={
                                member.paused
                                  ? `Resume @${member.name}`
                                  : `Pause @${member.name}`
                              }
                              onClick={() => handleTogglePause(member)}
                            >
                              {pendingAction === "pause"
                                ? "Pausing…"
                                : pendingAction === "resume"
                                  ? "Resuming…"
                                  : member.paused
                                    ? "Resume"
                                    : "Pause"}
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={isBotBusy}
                              aria-label={`Edit budget for @${member.name}`}
                              onClick={(e) =>
                                openBudgetModal(member, e.currentTarget)
                              }
                            >
                              Edit budget
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger-outline"
                              disabled={isBotBusy}
                              aria-busy={pendingAction === "archive"}
                              aria-label={`Archive @${member.name}`}
                              onClick={(e) => {
                                archiveTriggerRef.current = e.currentTarget;
                                setArchiveTarget(member);
                              }}
                            >
                              {pendingAction === "archive"
                                ? "Archiving…"
                                : "Archive"}
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}

                {/* Collapsible Archived Agents Disclosure */}
                <div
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
                      {archivedMembers.length === 0 ? (
                        <p className="muted" data-testid="archived-empty">
                          No archived agents in this swarm.
                        </p>
                      ) : (
                        archivedMembers.map((member) => {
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
                                  <span className="bot-name">
                                    @{member.name}
                                  </span>
                                  <span className="bot-role-title">
                                    {member.roleTitle}
                                  </span>
                                </div>
                                <span className="stamp stamp-muted">
                                  ARCHIVED
                                </span>
                              </div>
                              <div className="bot-budget-row">
                                <span>Tokens used</span>
                                <span>{formatTokens(member.tokensUsed)}</span>
                              </div>
                              <div className="bot-actions">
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
                              </div>
                            </article>
                          );
                        })
                      )}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </section>
      </div>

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
              <h2 id={budgetTitleId}>Edit budget for @{budgetTarget.name}</h2>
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
                  {formatTokens(budgetTarget.budget.maxTokens)}
                </span>{" "}
                tokens.
              </p>

              <div className="form-grid-2">
                <div>
                  <label className="label" htmlFor="budget-max-tokens">
                    Max tokens
                  </label>
                  <input
                    id="budget-max-tokens"
                    className="input tabular"
                    type="number"
                    min={0}
                    step={10000}
                    value={budgetMaxTokens}
                    onChange={(e) => setBudgetMaxTokens(e.target.value)}
                    required
                  />
                </div>

                <div>
                  <label className="label" htmlFor="budget-on-limit">
                    On token limit
                  </label>
                  <select
                    id="budget-on-limit"
                    className="input"
                    value={budgetOnLimit}
                    onChange={(e) =>
                      setBudgetOnLimit(e.target.value as BudgetLimitAction)
                    }
                  >
                    <option value="pause">pause (halt &amp; alert)</option>
                    <option value="fallback-local">
                      fallback-local (switch to local default)
                    </option>
                  </select>
                </div>
              </div>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={budgetForceResume}
                  onChange={(e) => setBudgetForceResume(e.target.checked)}
                />
                <span>
                  Force resume bot immediately after updating budget
                </span>
              </label>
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
                {budgetSubmitting ? "Saving…" : "Save budget"}
              </button>
            </div>
          </form>
        )}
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
              <h2 id={hireTitleId}>Hire persistent bot role</h2>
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

              <div className="form-grid-2">
                <div>
                  <label className="label" htmlFor="hire-bot-name">
                    Bot handle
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
                    {DEFAULT_ROLES.map((r) => (
                      <option key={r.roleId} value={r.roleId}>
                        {r.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="form-grid-2">
                <div>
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
                </div>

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

              <div className="form-grid-2">
                <div>
                  <label className="label" htmlFor="hire-max-tokens">
                    Max tokens
                  </label>
                  <input
                    id="hire-max-tokens"
                    className="input tabular"
                    type="number"
                    min={0}
                    step={10000}
                    value={hireMaxTokens}
                    onChange={(e) => setHireMaxTokens(e.target.value)}
                    required
                  />
                  <span className="hint">Default: 200,000 tokens</span>
                </div>

                <div>
                  <label className="label" htmlFor="hire-on-limit">
                    On token limit
                  </label>
                  <select
                    id="hire-on-limit"
                    className="input"
                    value={hireOnLimit}
                    onChange={(e) =>
                      setHireOnLimit(e.target.value as BudgetLimitAction)
                    }
                  >
                    <option value="pause">pause (halt &amp; alert)</option>
                    <option value="fallback-local">
                      fallback-local (switch to local default)
                    </option>
                  </select>
                </div>
              </div>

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
                {hireSubmitting ? "Hiring…" : "Hire bot"}
              </button>
            </div>
          </form>
        )}
      </dialog>
    </div>
  );
}

export default SwarmBoard;
