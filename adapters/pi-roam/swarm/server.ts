/**
 * In-memory, snapshot-friendly Chord Kinds server store for `anvil.swarm`:
 * - `anvil.swarm.role`
 * - `anvil.swarm.policy`
 * - `anvil.swarm.board`
 *
 * Enforces `contracts/swarm-board.v1.json` parity, deterministic `@mention`
 * extraction, idempotent `requestId` posting, `maxWorkers` and provider/metered
 * policy guardrails, and `recordUsage` budget enforcement (`pause` /
 * `fallback-local` with idempotent `kind: "budget"` `@coordinator` alerts).
 */

import {
  BOARD_CHORD_KIND,
  CHORD_KIND_BOARD,
  CHORD_KIND_POLICY,
  CHORD_KIND_ROLE,
  CONTRACT_LIMITS,
  POLICY_CHORD_KIND,
  ROLE_CHORD_KIND,
  assertAnvilStateLink,
  assertBoardPost,
  assertRoleBudget,
  assertRoleSpec,
  assertSwarmBoard,
  assertSwarmMember,
  codePointLength,
} from "./contract.ts";
import type {
  AnvilStateLink,
  BoardPost,
  BoardPostKind,
  PolicyConfig,
  ResolvedPolicyConfig,
  RoleBudget,
  RoleSpec,
  SwarmBoard,
  SwarmMember,
  SwarmStatus,
  WorkspaceMode,
} from "./contract.ts";
import {
  MENTION_ALL,
  MENTION_COORDINATOR,
  extractMentions,
  isValidMentionHandle,
} from "./mentions.ts";
import {
  PolicyViolationError,
  assertModelAllowed,
  assertPolicyEnforceable,
  createDefaultPolicyConfig,
  memberTokenLimit,
  mergePolicyConfig,
} from "./policy.ts";

export {
  BOARD_CHORD_KIND,
  CHORD_KIND_BOARD,
  CHORD_KIND_POLICY,
  CHORD_KIND_ROLE,
  POLICY_CHORD_KIND,
  ROLE_CHORD_KIND,
};

export type SwarmStoreErrorCode =
  | "INVALID_ID"
  | "INVALID_MEMBER_NAME"
  | "INVALID_DELTA_TOKENS"
  | "ROLE_NOT_FOUND"
  | "BOARD_NOT_FOUND"
  | "BOARD_ALREADY_EXISTS"
  | "MEMBER_NOT_FOUND"
  | "MEMBER_ALREADY_EXISTS"
  | "MEMBER_ARCHIVED"
  | "BUDGET_EXCEEDED"
  | "REQUEST_ID_CONFLICT"
  | "INVALID_SNAPSHOT";

export class SwarmStoreError extends Error {
  readonly code: SwarmStoreErrorCode;

  constructor(code: SwarmStoreErrorCode, message: string) {
    super(message);
    this.name = "SwarmStoreError";
    this.code = code;
  }
}

export interface SwarmStoreOptions {
  policy?: PolicyConfig;
  roles?: readonly RoleSpec[];
  now?: () => number;
  onListenerError?: (error: unknown, event: SwarmStoreEvent) => unknown;
}

export interface CreateBoardInput {
  boardId: string;
  goal?: string;
  status?: SwarmStatus;
  members?: readonly SwarmMember[];
  posts?: readonly BoardPost[];
  stateLink?: AnvilStateLink;
  meteredOptIn?: boolean;
}

export interface UpdateBoardInput {
  goal?: string;
  status?: SwarmStatus;
  stateLink?: AnvilStateLink | null;
}

export interface PostMessageInput {
  boardId: string;
  from: string;
  kind?: BoardPostKind;
  body: string;
  requestId?: string | null;
  at?: number;
}

export interface HireMemberInput {
  owner?: SwarmMember["owner"];
  specialty?: string;
  boardId: string;
  name: string;
  roleId: string;
  roleSpec?: RoleSpec;
  conversation?: string | null;
  workspaceMode?: WorkspaceMode;
  worktreePath?: string | null;
  model?: string | null;
  budget?: Partial<RoleBudget>;
  meteredOptIn?: boolean;
  joinedAt?: number;
  requestId?: string | null;
}

export interface HireIdempotencyRecord {
  memberName: string;
  payloadKey: string;
}

export interface BoardAuxiliaryState {
  boardId: string;
  goal: string;
  status: SwarmStatus;
  stateLink?: AnvilStateLink;
  members: SwarmMember[];
  budgetAlertLatches: string[];
  meteredOptInMembers: string[];
  hiresByRequestId: Record<string, HireIdempotencyRecord>;
}

export type SwarmStorePersistenceHook = (
  events: readonly SwarmStoreEvent[],
) => void;

export interface SwarmBoardSummary {
  boardId: string;
  goal: string;
  status: SwarmStatus;
  members: SwarmMember[];
  postCount: number;
  lastSeq: number;
  lastPostAt: number | null;
  lastPost: BoardPost | null;
  stateLink?: AnvilStateLink;
}

export interface MemberTargetInput {
  boardId: string;
  memberName: string;
}

export interface ResumeMemberInput extends MemberTargetInput {
  meteredOptIn?: boolean;
  force?: boolean;
}

export interface RestoreMemberInput extends MemberTargetInput {
  meteredOptIn?: boolean;
}

export interface UpdateMemberBudgetInput extends MemberTargetInput {
  budget: Partial<RoleBudget>;
  projectRole?: string;
  meteredOptIn?: boolean;
  at?: number;
}

export interface SetMemberModelInput extends MemberTargetInput {
  model: string | null;
  meteredOptIn?: boolean;
  force?: boolean;
}

export interface RecordUsageInput extends MemberTargetInput {
  deltaTokens: number;
  at?: number;
}

export interface RecordUsageResult {
  member: SwarmMember;
  effectiveLimit: number;
  limitReached: boolean;
  actionApplied: "none" | "pause" | "fallback-local";
  alertPost: BoardPost | null;
}

export interface SwarmStoreSnapshot {
  schemaVersion: 1;
  policy: ResolvedPolicyConfig;
  roles: Record<string, RoleSpec>;
  boards: Record<string, SwarmBoard>;
  budgetAlertLatches?: Record<string, string[]>;
  meteredOptInMembers?: Record<string, string[]>;
  hiresByRequestId?: Record<string, Record<string, HireIdempotencyRecord>>;
}

export type SwarmStoreEvent =
  | { type: "policy.updated"; policy: ResolvedPolicyConfig }
  | { type: "role.upserted"; role: RoleSpec }
  | { type: "role.deleted"; roleId: string }
  | { type: "board.created"; boardId: string; board: SwarmBoard }
  | { type: "board.updated"; boardId: string; board: SwarmBoard }
  | { type: "board.deleted"; boardId: string }
  | { type: "board.post"; boardId: string; post: BoardPost }
  | { type: "member.updated"; boardId: string; member: SwarmMember }
  | {
      type: "member.budget_limit";
      boardId: string;
      member: SwarmMember;
      effectiveLimit: number;
      action: "pause" | "fallback-local";
      alertPost: BoardPost;
    };

export type SwarmStoreListener = (event: SwarmStoreEvent) => unknown;

type StagedBudgetResult =
  | {
      member: SwarmMember;
      effectiveLimit: number;
      limitReached: boolean;
      actionApplied: "none";
      alertPost: null;
      latchKey: null;
    }
  | {
      member: SwarmMember;
      effectiveLimit: number;
      limitReached: true;
      actionApplied: "pause" | "fallback-local";
      alertPost: BoardPost;
      latchKey: string;
    };

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

interface StoredBoard {
  board: SwarmBoard;
  postsByRequestId: Map<string, BoardPost>;
  hiresByRequestId: Map<string, HireIdempotencyRecord>;
  budgetAlertLatches: Set<string>;
  meteredOptInMembers: Set<string>;
}

const MAX_BOARD_ID_LEN = 128;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function createNullRecord<T>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

function cloneBudget(budget: RoleBudget): RoleBudget {
  return {
    ...budget,
    ...(budget.workTools && { workTools: [...budget.workTools] }),
    allowedProviders: [...budget.allowedProviders],
  };
}

function cloneRole(role: RoleSpec): RoleSpec {
  return {
    roleId: role.roleId,
    title: role.title,
    source: role.source,
    instructions: role.instructions,
    tools: [...role.tools],
    workspaceMode: role.workspaceMode,
    model: role.model,
    budget: cloneBudget(role.budget),
    wakeOn: [...role.wakeOn],
    memoryScope: role.memoryScope,
  };
}

function clonePolicy(policy: ResolvedPolicyConfig): ResolvedPolicyConfig {
  return {
    defaultModel: policy.defaultModel,
    allowedProviders: [...policy.allowedProviders],
    meteredProviders: [...policy.meteredProviders],
    requireOptInForMetered: policy.requireOptInForMetered,
    maxWorkers: policy.maxWorkers,
    defaultOnLimit: policy.defaultOnLimit,
    defaultMaxTokens: policy.defaultMaxTokens,
    ownerTokenBudgetsEnabled: policy.ownerTokenBudgetsEnabled,
    monitorIntervalSeconds: policy.monitorIntervalSeconds,
    autoCreateBoardOnPrdInit: policy.autoCreateBoardOnPrdInit,
  };
}

function cloneMember(member: SwarmMember): SwarmMember {
  return {
    name: member.name,
    ...(member.owner && { owner: { ...member.owner } }),
    roleId: member.roleId,
    roleTitle: member.roleTitle,
    roleSource: member.roleSource,
    conversation: member.conversation,
    workspaceMode: member.workspaceMode,
    worktreePath: member.worktreePath,
    model: member.model,
    budget: cloneBudget(member.budget),
    tokensUsed: member.tokensUsed,
    paused: member.paused,
    fallbackActive: member.fallbackActive,
    archived: member.archived,
    joinedAt: member.joinedAt,
  };
}

function clonePost(post: BoardPost): BoardPost {
  return {
    seq: post.seq,
    at: post.at,
    from: post.from,
    kind: post.kind,
    body: post.body,
    mentions: [...post.mentions],
    requestId: post.requestId,
  };
}

function cloneStateLink(link: AnvilStateLink): AnvilStateLink {
  return {
    projectId: link.projectId,
    prdId: link.prdId,
    revision: link.revision,
    openDecisions: link.openDecisions,
    readyTasks: link.readyTasks,
    activeClaims: link.activeClaims,
    lastEventSeq: link.lastEventSeq,
  };
}

function cloneBoard(board: SwarmBoard): SwarmBoard {
  const cloned: SwarmBoard = {
    goal: board.goal,
    status: board.status,
    members: board.members.map(cloneMember),
    posts: board.posts.map(clonePost),
  };
  if (board.stateLink !== undefined) {
    cloned.stateLink = cloneStateLink(board.stateLink);
  }
  return cloned;
}

function assertBoardId(boardId: string): void {
  if (
    typeof boardId !== "string" ||
    boardId.trim().length === 0 ||
    boardId.trim() !== boardId ||
    boardId.length > MAX_BOARD_ID_LEN
  ) {
    throw new SwarmStoreError(
      "INVALID_ID",
      `boardId must be a non-empty trimmed string of length 1..${MAX_BOARD_ID_LEN}`,
    );
  }
}

function assertMemberName(name: string): void {
  if (typeof name !== "string" || !isValidMentionHandle(name)) {
    throw new SwarmStoreError(
      "INVALID_MEMBER_NAME",
      `Member name "${name}" must match ^[a-z0-9][a-z0-9_-]{0,31}$`,
    );
  }
  if (name === MENTION_ALL) {
    throw new SwarmStoreError(
      "INVALID_MEMBER_NAME",
      `Member name "${MENTION_ALL}" is reserved for broadcast mentions`,
    );
  }
}

function assertRequestId(requestId: string): void {
  if (typeof requestId !== "string") {
    throw new SwarmStoreError("INVALID_ID", "requestId must be a string");
  }
  const len = codePointLength(requestId);
  if (
    len < CONTRACT_LIMITS.requestIdMinLen ||
    len > CONTRACT_LIMITS.requestIdMaxLen
  ) {
    throw new SwarmStoreError(
      "INVALID_ID",
      `requestId length ${len} must be within ${CONTRACT_LIMITS.requestIdMinLen}..${CONTRACT_LIMITS.requestIdMaxLen}`,
    );
  }
}

function buildHirePayloadKey(input: HireMemberInput): string {
  const canonicalRoleSpec =
    input.roleSpec !== undefined
      ? {
          roleId: input.roleSpec.roleId,
          title: input.roleSpec.title,
          source: input.roleSpec.source,
          instructions: input.roleSpec.instructions,
          tools: Array.isArray(input.roleSpec.tools)
            ? [...input.roleSpec.tools]
            : input.roleSpec.tools,
          workspaceMode: input.roleSpec.workspaceMode,
          model: input.roleSpec.model,
          budget:
            input.roleSpec.budget && typeof input.roleSpec.budget === "object"
              ? {
                  allowedProviders: Array.isArray(
                    input.roleSpec.budget.allowedProviders,
                  )
                    ? [...input.roleSpec.budget.allowedProviders]
                    : input.roleSpec.budget.allowedProviders,
                  maxTokens: input.roleSpec.budget.maxTokens,
                  onLimit: input.roleSpec.budget.onLimit,
                  instructions: input.roleSpec.budget.instructions,
                  trigger: input.roleSpec.budget.trigger,
                  thinking: input.roleSpec.budget.thinking,
                  participation: input.roleSpec.budget.participation,
                  guestParticipationLimit: input.roleSpec.budget.guestParticipationLimit,
                  responseLength: input.roleSpec.budget.responseLength,
                  askFollowUps: input.roleSpec.budget.askFollowUps,
                  cooldownSeconds: input.roleSpec.budget.cooldownSeconds,
                  contextTokens: input.roleSpec.budget.contextTokens,
                  memoryMessages: input.roleSpec.budget.memoryMessages,
                  lifetimeMinutes: input.roleSpec.budget.lifetimeMinutes,
                  workTools: input.roleSpec.budget.workTools,
                }
              : input.roleSpec.budget,
          wakeOn: Array.isArray(input.roleSpec.wakeOn)
            ? [...input.roleSpec.wakeOn]
            : input.roleSpec.wakeOn,
          memoryScope: input.roleSpec.memoryScope,
        }
      : null;

  const canonicalBudget =
    input.budget !== undefined
      ? {
          hasAllowedProviders: input.budget.allowedProviders !== undefined,
          allowedProviders: Array.isArray(input.budget.allowedProviders)
            ? [...input.budget.allowedProviders]
            : null,
          hasMaxTokens: input.budget.maxTokens !== undefined,
          maxTokens: input.budget.maxTokens ?? null,
          hasOnLimit: input.budget.onLimit !== undefined,
          onLimit: input.budget.onLimit ?? null,
          instructions: input.budget.instructions,
          trigger: input.budget.trigger,
          thinking: input.budget.thinking,
          participation: input.budget.participation,
          guestParticipationLimit: input.budget.guestParticipationLimit,
          responseLength: input.budget.responseLength,
          askFollowUps: input.budget.askFollowUps,
          cooldownSeconds: input.budget.cooldownSeconds,
          contextTokens: input.budget.contextTokens,
          memoryMessages: input.budget.memoryMessages,
          lifetimeMinutes: input.budget.lifetimeMinutes,
          workTools: input.budget.workTools,
        }
      : null;

  return JSON.stringify({
    name: input.name,
    ownerId: input.owner?.id,
    specialty: input.specialty,
    roleId: input.roleId,
    roleSpec: canonicalRoleSpec,
    conversation: input.conversation ?? null,
    hasWorkspaceMode: input.workspaceMode !== undefined,
    workspaceMode: input.workspaceMode ?? null,
    worktreePath: input.worktreePath ?? null,
    hasModel: input.model !== undefined,
    model: input.model ?? null,
    budget: canonicalBudget,
    meteredOptIn: input.meteredOptIn === true,
  });
}

function buildBudgetAlertLatchKey(
  memberName: string,
  action: "pause" | "fallback-local",
  limit: number,
): string {
  return `${memberName}:${action}:${limit}`;
}

function clearMemberBudgetAlertLatches(
  latches: Set<string>,
  memberName: string,
): void {
  const prefix = `${memberName}:`;
  for (const key of [...latches]) {
    if (key.startsWith(prefix)) {
      latches.delete(key);
    }
  }
}

export class SwarmStore {
  #policy: ResolvedPolicyConfig;
  #roles = new Map<string, RoleSpec>();
  #boards = new Map<string, StoredBoard>();
  #listeners = new Set<SwarmStoreListener>();
  #now: () => number;
  #onListenerError?: (error: unknown, event: SwarmStoreEvent) => unknown;
  #persistenceHook: SwarmStorePersistenceHook | null = null;

  constructor(options: SwarmStoreOptions = {}) {
    this.#now = options.now ?? (() => Date.now());
    this.#onListenerError = options.onListenerError;
    this.#policy = options.policy
      ? assertPolicyEnforceable(options.policy)
      : createDefaultPolicyConfig();

    if (options.roles) {
      for (const role of options.roles) {
        this.putRole(role);
      }
    }
  }

  /**
   * Registers a synchronous write-through persistence hook invoked before
   * regular subscribers. Unlike regular listeners, errors thrown by the
   * persistence hook propagate synchronously to callers so mutations fail closed.
   */
  setPersistenceHook(hook: SwarmStorePersistenceHook | null): void {
    this.#persistenceHook = hook;
  }

  subscribe(listener: SwarmStoreListener): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  #reportListenerError(err: unknown, event: SwarmStoreEvent): void {
    if (!this.#onListenerError) {
      return;
    }
    try {
      const result: unknown = this.#onListenerError(err, event);
      if (isPromiseLike(result)) {
        void Promise.resolve(result).catch(() => {
          // Isolate async listener error handler rejections.
        });
      }
    } catch {
      // Isolate synchronous listener error handler failures.
    }
  }

  #emitBatch(events: readonly SwarmStoreEvent[]): void {
    if (events.length === 0) {
      return;
    }
    if (this.#persistenceHook !== null) {
      this.#persistenceHook(events);
    }
    for (const event of events) {
      for (const listener of [...this.#listeners]) {
        try {
          const result: unknown = listener(event);
          if (isPromiseLike(result)) {
            void Promise.resolve(result).catch((err: unknown) => {
              this.#reportListenerError(err, event);
            });
          }
        } catch (err) {
          this.#reportListenerError(err, event);
        }
      }
    }
  }

  #emit(event: SwarmStoreEvent): void {
    this.#emitBatch([event]);
  }

  // ---------------------------------------------------------------------------
  // Policy CRUD (`anvil.swarm.policy`)
  // ---------------------------------------------------------------------------

  getPolicy(): ResolvedPolicyConfig {
    return clonePolicy(this.#policy);
  }

  setPolicy(policy: PolicyConfig): ResolvedPolicyConfig {
    const resolved = assertPolicyEnforceable(policy);
    const currentDefaultModel = this.#policy.defaultModel;
    const defaultModelRotated = resolved.defaultModel !== currentDefaultModel;
    const migratedFallbackMembers: Array<{
      boardId: string;
      entry: StoredBoard;
      member: SwarmMember;
    }> = [];

    for (const [boardId, entry] of this.#boards.entries()) {
      const activeWorkers = this.#countActiveWorkers(entry.board);
      if (activeWorkers > resolved.maxWorkers) {
        throw new PolicyViolationError(
          "MAX_WORKERS_EXCEEDED",
          `Cannot lower maxWorkers to ${resolved.maxWorkers}: board "${boardId}" already has ${activeWorkers} active workers`,
        );
      }
      for (const member of entry.board.members) {
        const isCurrentFallback =
          member.fallbackActive && member.model === currentDefaultModel;
        if (isCurrentFallback) {
          if (defaultModelRotated) {
            migratedFallbackMembers.push({ boardId, entry, member });
          }
          continue;
        }
        if (!member.archived && member.model !== null) {
          assertModelAllowed(member.model, resolved, {
            budget: member.budget,
            meteredOptIn: entry.meteredOptInMembers.has(member.name),
          });
        }
      }
    }

    this.#policy = clonePolicy(resolved);
    for (const { entry, member } of migratedFallbackMembers) {
      member.model = this.#policy.defaultModel;
      entry.meteredOptInMembers.delete(member.name);
    }
    for (const entry of this.#boards.values()) {
      for (const member of entry.board.members) {
        const limit = memberTokenLimit(member, this.#policy);
        const limitReached = limit > 0 && member.tokensUsed >= limit;
        if (!limitReached) {
          clearMemberBudgetAlertLatches(entry.budgetAlertLatches, member.name);
        }
      }
    }

    const out = clonePolicy(this.#policy);
    const events: SwarmStoreEvent[] = [{ type: "policy.updated", policy: out }];
    for (const { boardId, member } of migratedFallbackMembers) {
      events.push({
        type: "member.updated",
        boardId,
        member: cloneMember(member),
      });
    }
    this.#emitBatch(events);
    return clonePolicy(this.#policy);
  }

  updatePolicy(patch: Partial<PolicyConfig>): ResolvedPolicyConfig {
    const merged = mergePolicyConfig(this.#policy, patch);
    return this.setPolicy(merged);
  }

  // ---------------------------------------------------------------------------
  // Role CRUD (`anvil.swarm.role`)
  // ---------------------------------------------------------------------------

  putRole(role: RoleSpec): RoleSpec {
    assertRoleSpec(role);
    const stored = cloneRole(role);
    this.#roles.set(stored.roleId, stored);
    const out = cloneRole(stored);
    this.#emit({ type: "role.upserted", role: out });
    return cloneRole(stored);
  }

  getRole(roleId: string): RoleSpec | undefined {
    const found = this.#roles.get(roleId);
    return found ? cloneRole(found) : undefined;
  }

  listRoles(filter?: { source?: string }): RoleSpec[] {
    const roles: RoleSpec[] = [];
    for (const role of this.#roles.values()) {
      if (filter?.source !== undefined && role.source !== filter.source) {
        continue;
      }
      roles.push(cloneRole(role));
    }
    roles.sort((a, b) => a.roleId.localeCompare(b.roleId));
    return roles;
  }

  deleteRole(roleId: string): boolean {
    const deleted = this.#roles.delete(roleId);
    if (deleted) {
      this.#emit({ type: "role.deleted", roleId });
    }
    return deleted;
  }

  // ---------------------------------------------------------------------------
  // Board CRUD (`anvil.swarm.board`)
  // ---------------------------------------------------------------------------

  #requireBoard(boardId: string): StoredBoard {
    const entry = this.#boards.get(boardId);
    if (!entry) {
      throw new SwarmStoreError("BOARD_NOT_FOUND", `Swarm board "${boardId}" not found`);
    }
    return entry;
  }

  #requireMember(boardId: string, memberName: string): {
    entry: StoredBoard;
    member: SwarmMember;
  } {
    const entry = this.#requireBoard(boardId);
    const member = entry.board.members.find((m) => m.name === memberName);
    if (!member) {
      throw new SwarmStoreError(
        "MEMBER_NOT_FOUND",
        `Member "${memberName}" not found on board "${boardId}"`,
      );
    }
    return { entry, member };
  }

  #buildStoredBoard(
    rawBoard: unknown,
    options?: {
      meteredOptIn?: boolean;
      meteredOptInMembers?: ReadonlySet<string>;
      budgetAlertLatches?: ReadonlySet<string>;
      hiresByRequestId?: ReadonlyMap<string, HireIdempotencyRecord>;
    },
  ): StoredBoard {
    const validatedBoard = assertSwarmBoard(rawBoard);
    const board = cloneBoard(validatedBoard);

    const seenMembers = new Set<string>();
    const meteredOptInMembers = new Set<string>();
    let activeWorkers = 0;
    for (const member of board.members) {
      assertMemberName(member.name);
      if (seenMembers.has(member.name)) {
        throw new SwarmStoreError(
          "MEMBER_ALREADY_EXISTS",
          `Duplicate member name "${member.name}" in board`,
        );
      }
      seenMembers.add(member.name);
      const optedIn =
        options?.meteredOptIn === true ||
        (options?.meteredOptInMembers?.has(member.name) ?? false);
      if (!member.archived) {
        activeWorkers += 1;
        if (member.model !== null) {
          const isFallbackLocal =
            member.fallbackActive && member.model === this.#policy.defaultModel;
          const access = assertModelAllowed(member.model, this.#policy, {
            budget: isFallbackLocal ? undefined : member.budget,
            meteredOptIn: optedIn,
          });
          if (access.metered && optedIn) {
            meteredOptInMembers.add(member.name);
          }
        }
      } else if (optedIn) {
        meteredOptInMembers.add(member.name);
      }
    }
    if (activeWorkers > this.#policy.maxWorkers) {
      throw new PolicyViolationError(
        "MAX_WORKERS_EXCEEDED",
        `Active member count ${activeWorkers} exceeds policy.maxWorkers (${this.#policy.maxWorkers})`,
      );
    }

    const postsByRequestId = new Map<string, BoardPost>();
    let prevSeq = 0;
    for (const post of board.posts) {
      if (post.seq <= prevSeq) {
        throw new SwarmStoreError(
          "INVALID_SNAPSHOT",
          `Board post seq ${post.seq} is not strictly greater than previous seq ${prevSeq}`,
        );
      }
      prevSeq = post.seq;
      if (post.requestId !== null) {
        if (postsByRequestId.has(post.requestId)) {
          throw new SwarmStoreError(
            "REQUEST_ID_CONFLICT",
            `Duplicate requestId "${post.requestId}" found in board posts`,
          );
        }
        postsByRequestId.set(post.requestId, post);
      }
    }

    const budgetAlertLatches = new Set<string>(options?.budgetAlertLatches ?? []);
    const hiresByRequestId = new Map<string, HireIdempotencyRecord>();
    if (options?.hiresByRequestId) {
      for (const [reqId, record] of options.hiresByRequestId.entries()) {
        if (!seenMembers.has(record.memberName)) {
          throw new SwarmStoreError(
            "INVALID_SNAPSHOT",
            `Snapshot hiresByRequestId["${reqId}"] references unknown member "${record.memberName}"`,
          );
        }
        hiresByRequestId.set(reqId, {
          memberName: record.memberName,
          payloadKey: record.payloadKey,
        });
      }
    }
    return {
      board,
      postsByRequestId,
      hiresByRequestId,
      budgetAlertLatches,
      meteredOptInMembers,
    };
  }

  createBoard(input: CreateBoardInput): SwarmBoard {
    assertBoardId(input.boardId);
    if (this.#boards.has(input.boardId)) {
      throw new SwarmStoreError(
        "BOARD_ALREADY_EXISTS",
        `Swarm board "${input.boardId}" already exists`,
      );
    }

    const candidate: Record<string, unknown> = {
      goal: input.goal ?? "",
      status: input.status ?? "active",
      members: input.members ?? [],
      posts: input.posts ?? [],
    };
    if (input.stateLink !== undefined) {
      candidate.stateLink = input.stateLink;
    }

    const stored = this.#buildStoredBoard(candidate, {
      meteredOptIn: input.meteredOptIn,
    });
    this.#boards.set(input.boardId, stored);

    const out = cloneBoard(stored.board);
    this.#emit({ type: "board.created", boardId: input.boardId, board: out });
    return cloneBoard(stored.board);
  }

  getBoard(boardId: string): SwarmBoard | undefined {
    const entry = this.#boards.get(boardId);
    return entry ? cloneBoard(entry.board) : undefined;
  }

  /**
   * Returns an O(M) board summary (where M is member count) without cloning or
   * scanning the full post log.
   */
  getBoardSummary(boardId: string): SwarmBoardSummary | undefined {
    const entry = this.#boards.get(boardId);
    if (!entry) {
      return undefined;
    }
    const lastPost = entry.board.posts.at(-1) ?? null;
    const summary: SwarmBoardSummary = {
      boardId,
      goal: entry.board.goal,
      status: entry.board.status,
      members: entry.board.members.map(cloneMember),
      postCount: entry.board.posts.length,
      lastSeq: lastPost?.seq ?? 0,
      lastPostAt: lastPost?.at ?? null,
      lastPost: lastPost ? clonePost(lastPost) : null,
    };
    if (entry.board.stateLink !== undefined) {
      summary.stateLink = cloneStateLink(entry.board.stateLink);
    }
    return summary;
  }

  listBoardSummaries(): SwarmBoardSummary[] {
    const items: SwarmBoardSummary[] = [];
    for (const boardId of this.#boards.keys()) {
      const summary = this.getBoardSummary(boardId);
      if (summary) {
        items.push(summary);
      }
    }
    items.sort((a, b) => a.boardId.localeCompare(b.boardId));
    return items;
  }

  listBoards(): Array<{ boardId: string; board: SwarmBoard }> {
    const items: Array<{ boardId: string; board: SwarmBoard }> = [];
    for (const [boardId, entry] of this.#boards.entries()) {
      items.push({ boardId, board: cloneBoard(entry.board) });
    }
    items.sort((a, b) => a.boardId.localeCompare(b.boardId));
    return items;
  }

  updateBoard(boardId: string, patch: UpdateBoardInput): SwarmBoard {
    const entry = this.#requireBoard(boardId);
    const next: SwarmBoard = cloneBoard(entry.board);

    if (patch.goal !== undefined) {
      next.goal = patch.goal;
    }
    if (patch.status !== undefined) {
      next.status = patch.status;
    }
    if (patch.stateLink === null) {
      delete next.stateLink;
    } else if (patch.stateLink !== undefined) {
      assertAnvilStateLink(patch.stateLink);
      next.stateLink = cloneStateLink(patch.stateLink);
    }

    assertSwarmBoard(next);
    entry.board.goal = next.goal;
    entry.board.status = next.status;
    if (next.stateLink !== undefined) {
      entry.board.stateLink = next.stateLink;
    } else {
      delete entry.board.stateLink;
    }

    const out = cloneBoard(entry.board);
    this.#emit({ type: "board.updated", boardId, board: out });
    return cloneBoard(entry.board);
  }

  deleteBoard(boardId: string): boolean {
    const deleted = this.#boards.delete(boardId);
    if (deleted) {
      this.#emit({ type: "board.deleted", boardId });
    }
    return deleted;
  }

  // ---------------------------------------------------------------------------
  // Append-only Idempotent Board Posts
  // ---------------------------------------------------------------------------

  postMessage(input: PostMessageInput): BoardPost {
    const entry = this.#requireBoard(input.boardId);
    const kind: BoardPostKind = input.kind ?? "message";
    const requestId = input.requestId ?? null;
    const at = input.at ?? this.#now();
    const mentions = extractMentions(input.body);

    const nextSeq = (entry.board.posts.at(-1)?.seq ?? 0) + 1;
    const candidate: BoardPost = {
      seq: nextSeq,
      at,
      from: input.from,
      kind,
      body: input.body,
      mentions,
      requestId,
    };
    assertBoardPost(candidate);

    if (requestId !== null) {
      const existing = entry.postsByRequestId.get(requestId);
      if (existing) {
        const samePayload =
          existing.from === candidate.from &&
          existing.kind === candidate.kind &&
          existing.body === candidate.body;
        if (!samePayload) {
          throw new SwarmStoreError(
            "REQUEST_ID_CONFLICT",
            `requestId "${requestId}" was already used with a different payload on board "${input.boardId}"`,
          );
        }
        return clonePost(existing);
      }
    }

    entry.board.posts.push(candidate);
    if (requestId !== null) {
      entry.postsByRequestId.set(requestId, candidate);
    }

    const out = clonePost(candidate);
    this.#emit({ type: "board.post", boardId: input.boardId, post: out });
    return clonePost(candidate);
  }

  // Derive the cooldown from committed replies so it survives a restart. A
  // silent assessment, mention, broadcast or delegated report never starts it.
  coolingDown(boardId: string, member: SwarmMember): boolean {
    const seconds = member.budget.cooldownSeconds ?? 60;
    if (!seconds) return false;
    const cutoff = Math.max(member.joinedAt, this.#now() - seconds * 1000);
    const posts = this.#requireBoard(boardId).board.posts;
    for (let index = posts.length - 1; index >= 0 && posts[index].at >= cutoff; index--) {
      const reply = posts[index];
      if (reply.from !== member.name) continue;
      const match = /^chat:(\d+):[^:]+:direct$/.exec(reply.requestId ?? "");
      if (!match) continue;
      const seq = Number(match[1]);
      const [parent] = this.getPosts(boardId, { sinceSeq: seq - 1, limit: 1 });
      if (parent?.seq === seq && parent.kind === "message" && !parent.mentions.length) return true;
    }
    return false;
  }

  getPosts(
    boardId: string,
    options?: { sinceSeq?: number; limit?: number },
  ): BoardPost[] {
    const entry = this.#requireBoard(boardId);
    const allPosts = entry.board.posts;
    const sinceSeq = options?.sinceSeq ?? 0;
    if (Number.isNaN(sinceSeq)) {
      return [];
    }

    let startIdx = 0;
    if (sinceSeq > 0) {
      let lo = 0;
      let hi = allPosts.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (allPosts[mid].seq <= sinceSeq) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
      startIdx = lo;
    }

    const endIdx =
      options?.limit !== undefined && options.limit >= 0
        ? Math.min(allPosts.length, startIdx + Math.floor(options.limit))
        : allPosts.length;

    const result: BoardPost[] = [];
    for (let i = startIdx; i < endIdx; i += 1) {
      result.push(clonePost(allPosts[i]));
    }
    return result;
  }

  // ---------------------------------------------------------------------------
  // Member Lifecycle (`hire`, `pause`, `resume`, `archive`, `restore`,
  // `updateBudget`, `setModel`)
  // ---------------------------------------------------------------------------

  getMember(boardId: string, memberName: string): SwarmMember | undefined {
    const entry = this.#boards.get(boardId);
    if (!entry) {
      return undefined;
    }
    const found = entry.board.members.find((m) => m.name === memberName);
    return found ? cloneMember(found) : undefined;
  }

  listMembers(
    boardId: string,
    options?: { includeArchived?: boolean },
  ): SwarmMember[] {
    const entry = this.#requireBoard(boardId);
    const includeArchived = options?.includeArchived ?? true;
    return entry.board.members
      .filter((m) => includeArchived || !m.archived)
      .map(cloneMember);
  }

  #countActiveWorkers(board: SwarmBoard): number {
    let count = 0;
    for (const m of board.members) {
      if (!m.archived) {
        count += 1;
      }
    }
    return count;
  }

  hireMember(input: HireMemberInput): SwarmMember {
    const entry = this.#requireBoard(input.boardId);
    assertMemberName(input.name);

    const requestId = input.requestId ?? null;
    let hirePayloadKey: string | null = null;
    if (requestId !== null) {
      assertRequestId(requestId);
      if (input.roleSpec !== undefined) {
        assertRoleSpec(input.roleSpec);
      }
      hirePayloadKey = buildHirePayloadKey(input);
      const existingHire = entry.hiresByRequestId.get(requestId);
      if (existingHire !== undefined) {
        if (existingHire.payloadKey !== hirePayloadKey) {
          throw new SwarmStoreError(
            "REQUEST_ID_CONFLICT",
            `requestId "${requestId}" was already used with a different hire payload on board "${input.boardId}"`,
          );
        }
        const existingMember = entry.board.members.find(
          (m) => m.name === existingHire.memberName,
        );
        if (!existingMember) {
          throw new SwarmStoreError(
            "REQUEST_ID_CONFLICT",
            `requestId "${requestId}" references missing member "${existingHire.memberName}" on board "${input.boardId}"`,
          );
        }
        return cloneMember(existingMember);
      }
    }

    if (entry.board.members.some((m) => m.name === input.name)) {
      throw new SwarmStoreError(
        "MEMBER_ALREADY_EXISTS",
        `Member "${input.name}" already exists on board "${input.boardId}"`,
      );
    }

    const activeWorkers = this.#countActiveWorkers(entry.board);
    if (activeWorkers >= this.#policy.maxWorkers) {
      throw new PolicyViolationError(
        "MAX_WORKERS_EXCEEDED",
        `Cannot hire "${input.name}": board "${input.boardId}" already has ${activeWorkers} active workers (maxWorkers=${this.#policy.maxWorkers})`,
      );
    }

    let role: RoleSpec;
    if (input.roleSpec !== undefined) {
      assertRoleSpec(input.roleSpec);
      if (input.roleSpec.roleId !== input.roleId) {
        throw new SwarmStoreError(
          "INVALID_ID",
          `roleSpec.roleId "${input.roleSpec.roleId}" does not match roleId "${input.roleId}"`,
        );
      }
      role = cloneRole(input.roleSpec);
    } else {
      const registered = this.#roles.get(input.roleId);
      if (!registered) {
        throw new SwarmStoreError(
          "ROLE_NOT_FOUND",
          `Role "${input.roleId}" is not registered`,
        );
      }
      role = cloneRole(registered);
    }

    const budget: RoleBudget = assertRoleBudget({
      ...role.budget,
      ...input.budget,
      allowedProviders:
        input.budget?.allowedProviders !== undefined
          ? [...input.budget.allowedProviders]
          : [...role.budget.allowedProviders],
      maxTokens: input.budget?.maxTokens ?? role.budget.maxTokens,
      onLimit: input.budget?.onLimit ?? role.budget.onLimit,
    });

    const resolvedModel: string | null =
      input.model !== undefined
        ? input.model
        : role.model ?? this.#policy.defaultModel;

    let meteredOptInGranted = false;
    if (resolvedModel !== null) {
      const access = assertModelAllowed(resolvedModel, this.#policy, {
        budget,
        meteredOptIn: input.meteredOptIn,
      });
      meteredOptInGranted = access.metered && input.meteredOptIn === true;
    }

    const member: SwarmMember = assertSwarmMember({
      name: input.name,
      roleId: role.roleId,
      ...(input.owner && { owner: { ...input.owner } }),
      roleTitle: input.specialty ?? role.title,
      roleSource: role.source,
      conversation: input.conversation ?? null,
      workspaceMode: input.workspaceMode ?? role.workspaceMode,
      worktreePath: input.worktreePath ?? null,
      model: resolvedModel,
      budget,
      tokensUsed: 0,
      paused: false,
      fallbackActive: false,
      archived: false,
      joinedAt: input.joinedAt ?? this.#now(),
    });

    entry.board.members.push(member);
    if (requestId !== null && hirePayloadKey !== null) {
      entry.hiresByRequestId.set(requestId, {
        memberName: member.name,
        payloadKey: hirePayloadKey,
      });
    }
    if (meteredOptInGranted) {
      entry.meteredOptInMembers.add(member.name);
    }
    const out = cloneMember(member);
    this.#emit({ type: "member.updated", boardId: input.boardId, member: out });
    return cloneMember(member);
  }

  pauseMember(input: MemberTargetInput): SwarmMember {
    const { member } = this.#requireMember(input.boardId, input.memberName);
    if (member.archived) {
      throw new SwarmStoreError(
        "MEMBER_ARCHIVED",
        `Cannot pause archived member "${input.memberName}"`,
      );
    }
    member.paused = true;
    const out = cloneMember(member);
    this.#emit({ type: "member.updated", boardId: input.boardId, member: out });
    return cloneMember(member);
  }

  resumeMember(input: ResumeMemberInput): SwarmMember {
    const { entry, member } = this.#requireMember(input.boardId, input.memberName);
    if (member.archived) {
      throw new SwarmStoreError(
        "MEMBER_ARCHIVED",
        `Cannot resume archived member "${input.memberName}"; restore it first`,
      );
    }

    const limit = memberTokenLimit(member, this.#policy);
    if (
      !input.force &&
      limit > 0 &&
      member.tokensUsed >= limit &&
      member.budget.onLimit === "pause"
    ) {
      throw new SwarmStoreError(
        "BUDGET_EXCEEDED",
        `Cannot resume member "${input.memberName}": tokensUsed (${member.tokensUsed}) reached limit (${limit}); increase budget first`,
      );
    }

    if (member.model !== null) {
      const isFallbackLocal =
        member.fallbackActive && member.model === this.#policy.defaultModel;
      const optedIn =
        input.meteredOptIn === true ||
        entry.meteredOptInMembers.has(member.name);
      const access = assertModelAllowed(member.model, this.#policy, {
        budget: isFallbackLocal ? undefined : member.budget,
        meteredOptIn: optedIn,
      });
      if (access.metered && optedIn) {
        entry.meteredOptInMembers.add(member.name);
      }
    }

    member.paused = false;
    const out = cloneMember(member);
    this.#emit({ type: "member.updated", boardId: input.boardId, member: out });
    return cloneMember(member);
  }

  archiveMember(input: MemberTargetInput): SwarmMember {
    const { member } = this.#requireMember(input.boardId, input.memberName);
    member.archived = true;
    member.paused = true;
    const out = cloneMember(member);
    this.#emit({ type: "member.updated", boardId: input.boardId, member: out });
    return cloneMember(member);
  }

  restoreMember(input: RestoreMemberInput): SwarmMember {
    const { entry, member } = this.#requireMember(input.boardId, input.memberName);
    if (!member.archived) {
      return cloneMember(member);
    }

    const activeWorkers = this.#countActiveWorkers(entry.board);
    if (activeWorkers >= this.#policy.maxWorkers) {
      throw new PolicyViolationError(
        "MAX_WORKERS_EXCEEDED",
        `Cannot restore "${input.memberName}": board "${input.boardId}" already has ${activeWorkers} active workers (maxWorkers=${this.#policy.maxWorkers})`,
      );
    }

    if (member.model !== null) {
      const isFallbackLocal =
        member.fallbackActive && member.model === this.#policy.defaultModel;
      const optedIn =
        input.meteredOptIn === true ||
        entry.meteredOptInMembers.has(member.name);
      const access = assertModelAllowed(member.model, this.#policy, {
        budget: isFallbackLocal ? undefined : member.budget,
        meteredOptIn: optedIn,
      });
      if (access.metered && optedIn) {
        entry.meteredOptInMembers.add(member.name);
      }
    }

    const limit = memberTokenLimit(member, this.#policy);
    const stillOverPauseLimit =
      limit > 0 &&
      member.tokensUsed >= limit &&
      member.budget.onLimit === "pause";

    member.archived = false;
    member.paused = stillOverPauseLimit;

    const out = cloneMember(member);
    this.#emit({ type: "member.updated", boardId: input.boardId, member: out });
    return cloneMember(member);
  }

  updateMemberBudget(input: UpdateMemberBudgetInput): SwarmMember {
    const { entry, member } = this.#requireMember(input.boardId, input.memberName);
    const nextBudget = assertRoleBudget({
      ...member.budget,
      ...input.budget,
      allowedProviders:
        input.budget.allowedProviders !== undefined
          ? [...input.budget.allowedProviders]
          : [...member.budget.allowedProviders],
      maxTokens: input.budget.maxTokens ?? member.budget.maxTokens,
      onLimit: input.budget.onLimit ?? member.budget.onLimit,
    });

    if (member.model !== null) {
      const isFallbackLocal =
        member.fallbackActive && member.model === this.#policy.defaultModel;
      const optedIn =
        input.meteredOptIn === true ||
        entry.meteredOptInMembers.has(member.name);
      assertModelAllowed(member.model, this.#policy, {
        budget: isFallbackLocal ? undefined : nextBudget,
        meteredOptIn: optedIn,
      });
    }

    const stagedMember: SwarmMember = {
      ...cloneMember(member),
      budget: nextBudget,
      ...(input.projectRole && member.conversation?.startsWith("project:") && { roleTitle: "Dynamic · " + input.projectRole }),
    };
    const staged = this.#stageBudgetGuardrail(entry, stagedMember, input.at);

    this.#commitStagedMemberAndAlert(input.boardId, entry, member, staged);
    return cloneMember(member);
  }

  setMemberModel(input: SetMemberModelInput): SwarmMember {
    const { entry, member } = this.#requireMember(input.boardId, input.memberName);

    const limit = memberTokenLimit({ ...member, model: input.model }, this.#policy);
    const overFallbackLimit =
      limit > 0 &&
      member.tokensUsed >= limit &&
      member.budget.onLimit === "fallback-local";

    if (
      overFallbackLimit &&
      !input.force &&
      input.model !== this.#policy.defaultModel
    ) {
      throw new SwarmStoreError(
        "BUDGET_EXCEEDED",
        `Cannot switch member "${input.memberName}" away from fallback model "${this.#policy.defaultModel}" while tokensUsed (${member.tokensUsed}) reached limit (${limit}); increase budget first`,
      );
    }

    const nextFallbackActive =
      overFallbackLimit && input.model === this.#policy.defaultModel;

    let meteredOptInGranted = false;
    if (input.model !== null) {
      const optedIn =
        input.meteredOptIn === true ||
        (member.model === input.model &&
          entry.meteredOptInMembers.has(member.name));
      const access = assertModelAllowed(input.model, this.#policy, {
        budget: nextFallbackActive ? undefined : member.budget,
        meteredOptIn: optedIn,
      });
      meteredOptInGranted = access.metered && optedIn;
    }

    const nextCandidate: SwarmMember = {
      ...cloneMember(member),
      model: input.model,
      fallbackActive: nextFallbackActive,
    };
    assertSwarmMember(nextCandidate);

    member.model = nextCandidate.model;
    member.fallbackActive = nextCandidate.fallbackActive;
    if (meteredOptInGranted) {
      entry.meteredOptInMembers.add(member.name);
    } else {
      entry.meteredOptInMembers.delete(member.name);
    }

    const out = cloneMember(member);
    this.#emit({ type: "member.updated", boardId: input.boardId, member: out });
    return cloneMember(member);
  }

  // ---------------------------------------------------------------------------
  // Token Usage & Budget Guardrail Enforcement
  // ---------------------------------------------------------------------------

  #stageBudgetGuardrail(
    entry: StoredBoard,
    stagedMember: SwarmMember,
    at?: number,
  ): StagedBudgetResult {
    const limit = memberTokenLimit(stagedMember, this.#policy);
    const limitReached = limit > 0 && stagedMember.tokensUsed >= limit;
    if (!limitReached) {
      assertSwarmMember(stagedMember);
      return {
        member: stagedMember,
        effectiveLimit: limit,
        limitReached: false,
        actionApplied: "none",
        alertPost: null,
        latchKey: null,
      };
    }

    const action = stagedMember.budget.onLimit;
    const latchKey = buildBudgetAlertLatchKey(stagedMember.name, action, limit);
    const alreadyAlerted = entry.budgetAlertLatches.has(latchKey);

    if (action === "pause") {
      stagedMember.paused = true;
    } else {
      stagedMember.fallbackActive = true;
      stagedMember.model = this.#policy.defaultModel;
    }
    assertSwarmMember(stagedMember);

    if (alreadyAlerted) {
      return {
        member: stagedMember,
        effectiveLimit: limit,
        limitReached: true,
        actionApplied: "none",
        alertPost: null,
        latchKey: null,
      };
    }

    const body =
      action === "pause"
        ? `@${MENTION_COORDINATOR} Budget limit reached for @${stagedMember.name} (${stagedMember.tokensUsed}/${limit} tokens); action=pause, member paused.`
        : `@${MENTION_COORDINATOR} Budget limit reached for @${stagedMember.name} (${stagedMember.tokensUsed}/${limit} tokens); action=fallback-local, switched model to ${this.#policy.defaultModel}.`;

    const alertPost: BoardPost = {
      seq: (entry.board.posts.at(-1)?.seq ?? 0) + 1,
      at: at ?? this.#now(),
      from: "system",
      kind: "budget",
      body,
      mentions: extractMentions(body),
      requestId: null,
    };
    assertBoardPost(alertPost);

    return {
      member: stagedMember,
      effectiveLimit: limit,
      limitReached: true,
      actionApplied: action,
      alertPost,
      latchKey,
    };
  }

  #commitStagedMemberAndAlert(
    boardId: string,
    entry: StoredBoard,
    member: SwarmMember,
    staged: StagedBudgetResult,
  ): void {
    member.budget = cloneBudget(staged.member.budget);
    member.roleTitle = staged.member.roleTitle;
    member.tokensUsed = staged.member.tokensUsed;
    member.paused = staged.member.paused;
    member.fallbackActive = staged.member.fallbackActive;
    member.model = staged.member.model;
    if (member.fallbackActive && member.model === this.#policy.defaultModel) {
      entry.meteredOptInMembers.delete(member.name);
    }
    if (!staged.limitReached) {
      clearMemberBudgetAlertLatches(entry.budgetAlertLatches, member.name);
    }

    const events: SwarmStoreEvent[] = [];
    if (staged.alertPost !== null) {
      entry.board.posts.push(staged.alertPost);
      entry.budgetAlertLatches.add(staged.latchKey);
      events.push(
        {
          type: "board.post",
          boardId,
          post: clonePost(staged.alertPost),
        },
        {
          type: "member.budget_limit",
          boardId,
          member: cloneMember(member),
          effectiveLimit: staged.effectiveLimit,
          action: staged.actionApplied,
          alertPost: clonePost(staged.alertPost),
        },
      );
    }

    events.push({
      type: "member.updated",
      boardId,
      member: cloneMember(member),
    });
    this.#emitBatch(events);
  }

  recordUsage(input: RecordUsageInput): RecordUsageResult {
    if (!Number.isSafeInteger(input.deltaTokens) || input.deltaTokens < 0) {
      throw new SwarmStoreError(
        "INVALID_DELTA_TOKENS",
        `deltaTokens must be a non-negative finite safe integer (received ${String(input.deltaTokens)})`,
      );
    }

    const { entry, member } = this.#requireMember(input.boardId, input.memberName);

    const nextTokensUsed = member.tokensUsed + input.deltaTokens;
    if (!Number.isSafeInteger(nextTokensUsed)) {
      throw new SwarmStoreError(
        "INVALID_DELTA_TOKENS",
        "tokensUsed overflowed Number.MAX_SAFE_INTEGER",
      );
    }

    const candidateMember: SwarmMember = {
      ...cloneMember(member),
      tokensUsed: nextTokensUsed,
    };
    const staged = this.#stageBudgetGuardrail(entry, candidateMember, input.at);

    this.#commitStagedMemberAndAlert(input.boardId, entry, member, staged);

    return {
      member: cloneMember(member),
      effectiveLimit: staged.effectiveLimit,
      limitReached: staged.limitReached,
      actionApplied: staged.actionApplied,
      alertPost: staged.alertPost ? clonePost(staged.alertPost) : null,
    };
  }

  // ---------------------------------------------------------------------------
  // Scoped Auxiliary State & Deterministic Snapshots
  // ---------------------------------------------------------------------------

  listBoardIds(): string[] {
    return [...this.#boards.keys()].sort((a, b) => a.localeCompare(b));
  }

  /**
   * Returns a scoped O(members + latches + optIns + hires) view of a single
   * board's metadata and auxiliary maps without cloning its post log.
   */
  exportBoardAuxiliaryState(boardId: string): BoardAuxiliaryState | undefined {
    const entry = this.#boards.get(boardId);
    if (!entry) {
      return undefined;
    }
    const hiresByRequestId = createNullRecord<HireIdempotencyRecord>();
    for (const reqId of [...entry.hiresByRequestId.keys()].sort()) {
      const rec = entry.hiresByRequestId.get(reqId)!;
      hiresByRequestId[reqId] = {
        memberName: rec.memberName,
        payloadKey: rec.payloadKey,
      };
    }
    const state: BoardAuxiliaryState = {
      boardId,
      goal: entry.board.goal,
      status: entry.board.status,
      members: entry.board.members.map(cloneMember),
      budgetAlertLatches: [...entry.budgetAlertLatches].sort(),
      meteredOptInMembers: [...entry.meteredOptInMembers].sort(),
      hiresByRequestId,
    };
    if (entry.board.stateLink !== undefined) {
      state.stateLink = cloneStateLink(entry.board.stateLink);
    }
    return state;
  }

  /**
   * Atomically replaces this store's in-memory state from a validated snapshot
   * while preserving registered listeners and persistence hooks (used for
   * transactional rollback on persistence failure).
   */
  restoreFromSnapshot(snapshot: unknown): void {
    const validated = SwarmStore.fromSnapshot(snapshot, {
      now: this.#now,
      onListenerError: this.#onListenerError,
    });
    this.#policy = validated.#policy;
    this.#roles = validated.#roles;
    this.#boards = validated.#boards;
  }

  exportSnapshot(): SwarmStoreSnapshot {
    const roles = createNullRecord<RoleSpec>();
    for (const role of this.listRoles()) {
      roles[role.roleId] = role;
    }

    const boards = createNullRecord<SwarmBoard>();
    const budgetAlertLatches = createNullRecord<string[]>();
    const meteredOptInMembers = createNullRecord<string[]>();
    const hiresByRequestId = createNullRecord<Record<string, HireIdempotencyRecord>>();
    let hasLatches = false;
    let hasMeteredOptIns = false;
    let hasHires = false;

    for (const { boardId, board } of this.listBoards()) {
      boards[boardId] = board;
      const entry = this.#boards.get(boardId)!;
      if (entry.budgetAlertLatches.size > 0) {
        budgetAlertLatches[boardId] = [...entry.budgetAlertLatches].sort();
        hasLatches = true;
      }
      if (entry.meteredOptInMembers.size > 0) {
        meteredOptInMembers[boardId] = [...entry.meteredOptInMembers].sort();
        hasMeteredOptIns = true;
      }
      if (entry.hiresByRequestId.size > 0) {
        const boardHires = createNullRecord<HireIdempotencyRecord>();
        for (const reqId of [...entry.hiresByRequestId.keys()].sort()) {
          const rec = entry.hiresByRequestId.get(reqId)!;
          boardHires[reqId] = {
            memberName: rec.memberName,
            payloadKey: rec.payloadKey,
          };
        }
        hiresByRequestId[boardId] = boardHires;
        hasHires = true;
      }
    }

    const snapshot: SwarmStoreSnapshot = {
      schemaVersion: 1,
      policy: this.getPolicy(),
      roles,
      boards,
    };
    if (hasLatches) {
      snapshot.budgetAlertLatches = budgetAlertLatches;
    }
    if (hasMeteredOptIns) {
      snapshot.meteredOptInMembers = meteredOptInMembers;
    }
    if (hasHires) {
      snapshot.hiresByRequestId = hiresByRequestId;
    }
    return snapshot;
  }

  static fromSnapshot(
    snapshot: unknown,
    options?: Pick<SwarmStoreOptions, "now" | "onListenerError">,
  ): SwarmStore {
    if (!isPlainRecord(snapshot)) {
      throw new SwarmStoreError("INVALID_SNAPSHOT", "Snapshot must be an object");
    }

    const raw = snapshot;
    const allowedSnapshotKeys = new Set([
      "schemaVersion",
      "policy",
      "roles",
      "boards",
      "budgetAlertLatches",
      "meteredOptInMembers",
      "hiresByRequestId",
    ]);
    for (const key of Object.keys(raw)) {
      if (!allowedSnapshotKeys.has(key)) {
        throw new SwarmStoreError(
          "INVALID_SNAPSHOT",
          `Unexpected snapshot property "${key}"`,
        );
      }
    }
    if (raw.schemaVersion !== 1) {
      throw new SwarmStoreError(
        "INVALID_SNAPSHOT",
        `Unsupported snapshot schemaVersion: ${String(raw.schemaVersion)}`,
      );
    }

    if (!isPlainRecord(raw.roles)) {
      throw new SwarmStoreError("INVALID_SNAPSHOT", "Snapshot roles must be an object map");
    }

    if (!isPlainRecord(raw.boards)) {
      throw new SwarmStoreError("INVALID_SNAPSHOT", "Snapshot boards must be an object map");
    }

    if (!isPlainRecord(raw.policy)) {
      throw new SwarmStoreError(
        "INVALID_SNAPSHOT",
        "Snapshot policy must be a PolicyConfig object",
      );
    }

    const latchMap = new Map<string, Set<string>>();
    if (raw.budgetAlertLatches !== undefined) {
      if (!isPlainRecord(raw.budgetAlertLatches)) {
        throw new SwarmStoreError(
          "INVALID_SNAPSHOT",
          "Snapshot budgetAlertLatches must be an object map",
        );
      }
      for (const [boardId, latches] of Object.entries(raw.budgetAlertLatches)) {
        if (
          !Array.isArray(latches) ||
          latches.some((k) => typeof k !== "string" || k.length === 0)
        ) {
          throw new SwarmStoreError(
            "INVALID_SNAPSHOT",
            `Snapshot budgetAlertLatches["${boardId}"] must be an array of non-empty strings`,
          );
        }
        latchMap.set(boardId, new Set(latches as string[]));
      }
    }

    const meteredMap = new Map<string, Set<string>>();
    if (raw.meteredOptInMembers !== undefined) {
      if (!isPlainRecord(raw.meteredOptInMembers)) {
        throw new SwarmStoreError(
          "INVALID_SNAPSHOT",
          "Snapshot meteredOptInMembers must be an object map",
        );
      }
      for (const [boardId, members] of Object.entries(raw.meteredOptInMembers)) {
        if (
          !Array.isArray(members) ||
          members.some((m) => typeof m !== "string" || !isValidMentionHandle(m))
        ) {
          throw new SwarmStoreError(
            "INVALID_SNAPSHOT",
            `Snapshot meteredOptInMembers["${boardId}"] must be an array of valid member handles`,
          );
        }
        meteredMap.set(boardId, new Set(members as string[]));
      }
    }

    const hiresMap = new Map<string, Map<string, HireIdempotencyRecord>>();
    if (raw.hiresByRequestId !== undefined) {
      if (!isPlainRecord(raw.hiresByRequestId)) {
        throw new SwarmStoreError(
          "INVALID_SNAPSHOT",
          "Snapshot hiresByRequestId must be an object map",
        );
      }
      for (const [boardId, records] of Object.entries(raw.hiresByRequestId)) {
        if (!isPlainRecord(records)) {
          throw new SwarmStoreError(
            "INVALID_SNAPSHOT",
            `Snapshot hiresByRequestId["${boardId}"] must be an object map`,
          );
        }
        const boardHires = new Map<string, HireIdempotencyRecord>();
        for (const [reqId, rec] of Object.entries(records)) {
          if (
            typeof reqId !== "string" ||
            codePointLength(reqId) < CONTRACT_LIMITS.requestIdMinLen ||
            codePointLength(reqId) > CONTRACT_LIMITS.requestIdMaxLen
          ) {
            throw new SwarmStoreError(
              "INVALID_SNAPSHOT",
              `Snapshot hiresByRequestId["${boardId}"] contains invalid requestId "${reqId}"`,
            );
          }
          if (!isPlainRecord(rec)) {
            throw new SwarmStoreError(
              "INVALID_SNAPSHOT",
              `Snapshot hiresByRequestId["${boardId}"]["${reqId}"] must be an object`,
            );
          }
          const recKeys = Object.keys(rec);
          if (
            recKeys.length !== 2 ||
            typeof rec.memberName !== "string" ||
            !isValidMentionHandle(rec.memberName) ||
            typeof rec.payloadKey !== "string" ||
            rec.payloadKey.length === 0
          ) {
            throw new SwarmStoreError(
              "INVALID_SNAPSHOT",
              `Snapshot hiresByRequestId["${boardId}"]["${reqId}"] must contain valid memberName and payloadKey`,
            );
          }
          boardHires.set(reqId, {
            memberName: rec.memberName,
            payloadKey: rec.payloadKey,
          });
        }
        hiresMap.set(boardId, boardHires);
      }
    }

    const validatedPolicy = assertPolicyEnforceable(raw.policy as unknown as PolicyConfig);

    const store = new SwarmStore({
      policy: validatedPolicy,
      now: options?.now,
      onListenerError: options?.onListenerError,
    });

    for (const [roleId, roleValue] of Object.entries(raw.roles)) {
      const role = assertRoleSpec(roleValue);
      if (role.roleId !== roleId) {
        throw new SwarmStoreError(
          "INVALID_SNAPSHOT",
          `Snapshot role key "${roleId}" does not match role.roleId "${role.roleId}"`,
        );
      }
      store.putRole(role);
    }

    for (const [boardId, boardValue] of Object.entries(raw.boards)) {
      assertBoardId(boardId);
      const stored = store.#buildStoredBoard(boardValue, {
        budgetAlertLatches: latchMap.get(boardId),
        meteredOptInMembers: meteredMap.get(boardId),
        hiresByRequestId: hiresMap.get(boardId),
      });
      store.#boards.set(boardId, stored);
    }

    return store;
  }
}
