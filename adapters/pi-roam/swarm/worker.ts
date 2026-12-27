/**
 * Persistent bot worker extension adapter for `@earendil-works/pi-durable`.
 *
 * Implements:
 * - Isolated per-bot role prompt injection via `section("anvil-swarm-role", ...)`
 *   with zero sibling prompt bleed across concurrent bots
 * - Deny-by-default tool allowlist enforcement via `AgentKind.setTools`
 * - Git worktree lifecycle integration (`inherit` / `branch` / `share`) via
 *   `WorktreeManager` with rollback on failed hire and fail-closed cleanup
 * - Pre-turn & post-turn token budget hooks backed by `SwarmStore.recordUsage`
 *   and `effectiveMaxTokens` (`200000` default):
 *     - `pause`: halts the turn, marks member paused, and appends `kind: "budget"` alert
 *     - `fallback-local`: switches model via `AgentKind.setModel(policy.defaultModel)`
 *       and appends `kind: "budget"` alert
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { ROLE_SOURCE_ANVIL_STATE, assertRoleSpec } from "./contract.ts";
import type {
  BoardPost,
  RoleBudget,
  RoleSpec,
  SwarmMember,
  WorkspaceMode,
} from "./contract.ts";
import { effectiveMaxTokens } from "./policy.ts";
import {
  RoleInheritanceRegistry,
  RoleOverrideError,
  canonicalizeToolId,
  isReadOnlyStandingRoleId,
} from "./roles.ts";
import { SwarmStore } from "./server.ts";
import type { RecordUsageResult, SwarmStoreEvent } from "./server.ts";
import { WorktreeManager } from "./worktree.ts";
import type { RemoveWorktreeResult, WorktreeInfo } from "./worktree.ts";

export const ROLE_PROMPT_SECTION_ID = "anvil-swarm-role";

export type WorkerExtensionErrorCode =
  | "INVALID_CONVERSATION_ID"
  | "CONVERSATION_MISMATCH"
  | "WORKER_ALREADY_BOUND"
  | "WORKER_NOT_BOUND"
  | "ROLE_NOT_FOUND"
  | "TOOL_NOT_ALLOWED"
  | "WORKTREE_MANAGER_REQUIRED";

export class WorkerExtensionError extends Error {
  readonly code: WorkerExtensionErrorCode;

  constructor(code: WorkerExtensionErrorCode, message: string) {
    super(message);
    this.name = "WorkerExtensionError";
    this.code = code;
  }
}

/**
 * Typed `@earendil-works/pi-durable`-compatible system prompt builder surface.
 */
export interface DurablePromptBuilder {
  readonly conversationId: string;
  section(id: string, content: string): void;
  getSection?(id: string): string | undefined;
}

/**
 * Typed `@earendil-works/pi-durable`-compatible `AgentKind` control handle.
 */
export interface AgentKindHandle {
  readonly conversationId: string;
  setTools(allowedTools: readonly string[]): void | Promise<void>;
  setModel(model: string): void | Promise<void>;
  getModel?(): string | null | Promise<string | null>;
  getTools?(): readonly string[] | Promise<readonly string[]>;
}

export interface SpawnWorkerInput {
  boardId: string;
  memberName: string;
  roleId: string;
  roleSpec?: RoleSpec;
  conversationId: string;
  agent: AgentKindHandle;
  workspaceMode?: WorkspaceMode;
  baseRef?: string;
  branchName?: string;
  model?: string | null;
  budget?: Partial<RoleBudget>;
  meteredOptIn?: boolean;
  /**
   * Optional runtime tool catalog. When provided, the effective allowlist is
   * the intersection of `role.tools` and `availableTools` (still deny-by-default).
   */
  availableTools?: readonly string[];
  joinedAt?: number;
}

export interface WorkerBinding {
  readonly conversationId: string;
  readonly boardId: string;
  readonly memberName: string;
  readonly role: RoleSpec;
  readonly allowedTools: readonly string[];
  readonly workspaceMode: WorkspaceMode;
  readonly worktree: WorktreeInfo | null;
}

export interface SpawnWorkerResult {
  readonly binding: WorkerBinding;
  readonly member: SwarmMember;
}

export interface PreTurnHookInput {
  readonly conversationId: string;
  readonly prompt?: DurablePromptBuilder;
  readonly agent?: AgentKindHandle;
  /** Optional tokens to record before executing this turn (e.g. prompt tokens). */
  readonly deltaTokens?: number;
  readonly at?: number;
}

export interface PreTurnHookResult {
  readonly allowed: boolean;
  readonly blockedReason?:
    | "worker_not_bound"
    | "member_not_found"
    | "archived"
    | "paused"
    | "budget_pause";
  readonly member: SwarmMember | null;
  readonly effectiveLimit: number;
  readonly model: string | null;
  readonly fallbackApplied: boolean;
  readonly alertPost: BoardPost | null;
  readonly promptInjected: boolean;
  /**
   * Idempotent release callback for this turn's FIFO lock. Call in a `catch`
   * or `finally` block if the turn aborts before `afterTurn` runs.
   */
  readonly releaseTurn?: () => void;
  /**
   * Ownership token for this turn's FIFO lock. Pass to `afterTurn({ turnToken })`
   * so `afterTurn` releases strictly this turn's lock.
   */
  readonly turnToken?: number;
}

export interface PostTurnHookInput {
  readonly conversationId: string;
  readonly deltaTokens: number;
  readonly agent?: AgentKindHandle;
  readonly at?: number;
  readonly turnToken?: number;
}

export interface PostTurnHookResult {
  readonly usage: RecordUsageResult;
  readonly modelSwitchedTo: string | null;
}

export interface ToolAccessDecision {
  readonly allowed: boolean;
  readonly toolName: string;
  readonly reason?: string;
}

export interface RetireWorkerInput {
  readonly conversationId: string;
  readonly archiveMember?: boolean;
  readonly removeWorktree?: boolean;
  readonly baseRef?: string;
  readonly deleteBranch?: boolean;
  readonly force?: boolean;
}

export interface RetireWorkerResult {
  readonly unbound: boolean;
  readonly member: SwarmMember | null;
  readonly worktreeRemoval: RemoveWorktreeResult | null;
}

export interface SwarmWorkerExtensionOptions {
  store: SwarmStore;
  worktreeManager?: WorktreeManager;
  roleRegistry?: RoleInheritanceRegistry;
  onWorktreeCleanupError?: (
    error: unknown,
    context: {
      conversationId: string;
      boardId: string;
      memberName: string;
      worktreePath: string;
    },
  ) => void;
}

interface TurnLockState {
  locked: boolean;
  ownerToken: number;
  queue: Array<() => void>;
}

interface InternalWorkerRecord {
  readonly conversationId: string;
  readonly boardId: string;
  readonly memberName: string;
  readonly role: RoleSpec;
  readonly allowedTools: readonly string[];
  readonly allowedToolSet: ReadonlySet<string>;
  readonly workspaceMode: WorkspaceMode;
  readonly worktree: WorktreeInfo | null;
  readonly agent: AgentKindHandle;
  lastSyncedModel: string | null;
  worktreeRemoved: boolean;
}

function memberLookupKey(boardId: string, memberName: string): string {
  return `${boardId}\0${memberName}`;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function assertConversationId(conversationId: string): string {
  if (
    typeof conversationId !== "string" ||
    conversationId.trim().length === 0 ||
    conversationId.trim() !== conversationId ||
    conversationId.length > 128
  ) {
    throw new WorkerExtensionError(
      "INVALID_CONVERSATION_ID",
      `conversationId must be a non-empty trimmed string of length 1..128`,
    );
  }
  return conversationId;
}

function cloneRoleSpec(role: RoleSpec): RoleSpec {
  return {
    roleId: role.roleId,
    title: role.title,
    source: role.source,
    instructions: role.instructions,
    tools: [...role.tools],
    workspaceMode: role.workspaceMode,
    model: role.model,
    budget: {
      allowedProviders: [...role.budget.allowedProviders],
      maxTokens: role.budget.maxTokens,
      onLimit: role.budget.onLimit,
    },
    wakeOn: [...role.wakeOn],
    memoryScope: role.memoryScope,
  };
}

function computeAllowedTools(
  roleTools: readonly string[],
  availableTools?: readonly string[],
): string[] {
  const availableSet = availableTools
    ? new Set(
        availableTools
          .filter((tool): tool is string => typeof tool === "string")
          .map(canonicalizeToolId)
          .filter((tool) => tool.length > 0),
      )
    : null;
  const seen = new Set<string>();
  const allowed: string[] = [];

  for (const rawTool of roleTools) {
    if (typeof rawTool !== "string") {
      continue;
    }
    const tool = canonicalizeToolId(rawTool);
    if (tool.length === 0) {
      continue;
    }
    if (availableSet !== null && !availableSet.has(tool)) {
      continue;
    }
    if (!seen.has(tool)) {
      seen.add(tool);
      allowed.push(tool);
    }
  }
  return allowed;
}

function toPublicBinding(record: InternalWorkerRecord): WorkerBinding {
  return {
    conversationId: record.conversationId,
    boardId: record.boardId,
    memberName: record.memberName,
    role: cloneRoleSpec(record.role),
    allowedTools: [...record.allowedTools],
    workspaceMode: record.workspaceMode,
    worktree: record.worktree ? { ...record.worktree } : null,
  };
}

/**
 * Formats the deterministic role system prompt injected exclusively into the
 * target bot's own `section("anvil-swarm-role", ...)`.
 */
export function formatRolePromptSection(binding: WorkerBinding): string {
  const lines: string[] = [
    `# Swarm Worker Role: ${binding.role.title} (@${binding.memberName})`,
    `- Board: ${binding.boardId}`,
    `- Role ID: ${binding.role.roleId} (source: ${binding.role.source})`,
    `- Workspace Mode: ${binding.workspaceMode}`,
  ];
  if (binding.worktree !== null) {
    lines.push(`- Worktree Path: ${binding.worktree.path}`);
    if (binding.worktree.branch !== null) {
      lines.push(`- Worktree Branch: ${binding.worktree.branch}`);
    }
  }
  lines.push(
    `- Allowed Tools: ${binding.allowedTools.length > 0 ? binding.allowedTools.join(", ") : "(none)"}`,
  );
  if (binding.role.instructions.trim().length > 0) {
    lines.push("", "## Role Instructions", binding.role.instructions);
  }
  return lines.join("\n");
}

export class SwarmWorkerExtension {
  readonly name = "anvil.swarm.worker";
  readonly sectionId = ROLE_PROMPT_SECTION_ID;

  readonly #store: SwarmStore;
  readonly #worktreeManager: WorktreeManager | null;
  readonly #roleRegistry: RoleInheritanceRegistry | null;
  readonly #onWorktreeCleanupError?: SwarmWorkerExtensionOptions["onWorktreeCleanupError"];
  readonly #workersByConversation = new Map<string, InternalWorkerRecord>();
  readonly #conversationByMemberKey = new Map<string, string>();
  readonly #spawningConversations = new Set<string>();
  readonly #turnLocks = new Map<string, TurnLockState>();
  readonly #unsubscribeStore: () => void;
  #nextLockToken = 0;

  constructor(options: SwarmWorkerExtensionOptions) {
    this.#store = options.store;
    this.#worktreeManager = options.worktreeManager ?? null;
    this.#roleRegistry = options.roleRegistry ?? null;
    this.#onWorktreeCleanupError = options.onWorktreeCleanupError;
    this.#unsubscribeStore = this.#store.subscribe((event) => {
      this.#handleStoreEvent(event);
    });
  }

  /**
   * Unsubscribes from `SwarmStore` notifications.
   */
  dispose(): void {
    this.#unsubscribeStore();
  }

  #syncAgentModel(record: InternalWorkerRecord, targetModel: string): void {
    if (targetModel === record.lastSyncedModel) {
      return;
    }
    record.lastSyncedModel = targetModel;
    try {
      const result = record.agent.setModel(targetModel);
      if (isPromiseLike(result)) {
        void Promise.resolve(result).catch(() => {
          if (record.lastSyncedModel === targetModel) {
            record.lastSyncedModel = null;
          }
        });
      }
    } catch {
      if (record.lastSyncedModel === targetModel) {
        record.lastSyncedModel = null;
      }
    }
  }

  #handleStoreEvent(event: SwarmStoreEvent): void {
    if (event.type === "policy.updated") {
      const nextDefaultModel = event.policy.defaultModel;
      for (const record of this.#workersByConversation.values()) {
        const member = this.#store.getMember(record.boardId, record.memberName);
        if (!member || member.archived) {
          continue;
        }
        if (member.model === null || member.fallbackActive) {
          this.#syncAgentModel(record, nextDefaultModel);
        }
      }
      return;
    }

    if (event.type !== "member.updated") {
      return;
    }
    const conversationId = this.#conversationByMemberKey.get(
      memberLookupKey(event.boardId, event.member.name),
    );
    if (!conversationId) {
      return;
    }
    const record = this.#workersByConversation.get(conversationId);
    if (!record) {
      return;
    }

    if (event.member.archived) {
      if (
        record.worktree !== null &&
        record.worktree.managed &&
        !record.worktreeRemoved &&
        this.#worktreeManager !== null
      ) {
        try {
          this.#worktreeManager.removeWorktree({
            worktreePath: record.worktree.path,
            mode: record.worktree.mode,
            baseRef: record.worktree.baseRef,
            branchName: record.worktree.branch ?? undefined,
            deleteBranch: true,
            force: false,
          });
          record.worktreeRemoved = true;
        } catch (err) {
          this.#onWorktreeCleanupError?.(err, {
            conversationId: record.conversationId,
            boardId: record.boardId,
            memberName: record.memberName,
            worktreePath: record.worktree.path,
          });
        }
      }
      return;
    }

    const policy = this.#store.getPolicy();
    const targetModel = event.member.fallbackActive
      ? policy.defaultModel
      : (event.member.model ?? policy.defaultModel);

    this.#syncAgentModel(record, targetModel);
  }

  #getActiveLockToken(conversationId: string): number {
    const state = this.#turnLocks.get(conversationId);
    if (!state || !state.locked) {
      return 0;
    }
    return state.ownerToken;
  }

  async #acquireTurnLock(conversationId: string): Promise<number> {
    let state = this.#turnLocks.get(conversationId);
    if (!state) {
      state = { locked: false, ownerToken: 0, queue: [] };
      this.#turnLocks.set(conversationId, state);
    }
    if (!state.locked) {
      state.locked = true;
      const token = ++this.#nextLockToken;
      state.ownerToken = token;
      return token;
    }
    await new Promise<void>((resolve) => {
      state.queue.push(resolve);
    });
    const token = ++this.#nextLockToken;
    state.ownerToken = token;
    return token;
  }

  #releaseTurnLockByToken(conversationId: string, token: number): boolean {
    const state = this.#turnLocks.get(conversationId);
    if (!state || !state.locked || state.ownerToken !== token) {
      return false;
    }
    return this.releaseTurnLock(conversationId);
  }

  /**
   * Releases the active per-`conversationId` FIFO turn lock and hands ownership
   * to the next queued turn (if any). Safe to call in error/abort recovery
   * paths when `afterTurn` will not run.
   */
  releaseTurnLock(conversationId: string): boolean {
    const state = this.#turnLocks.get(conversationId);
    if (!state || !state.locked) {
      return false;
    }
    const next = state.queue.shift();
    if (next) {
      state.ownerToken = 0;
      next();
    } else {
      state.locked = false;
      state.ownerToken = 0;
      this.#turnLocks.delete(conversationId);
    }
    return true;
  }

  getWorker(conversationId: string): WorkerBinding | undefined {
    const record = this.#workersByConversation.get(conversationId);
    return record ? toPublicBinding(record) : undefined;
  }

  listWorkers(): WorkerBinding[] {
    return [...this.#workersByConversation.values()]
      .map(toPublicBinding)
      .sort((a, b) => a.conversationId.localeCompare(b.conversationId));
  }

  /**
   * Spawns and binds a persistent bot worker:
   * 1. Resolves its `RoleSpec`
   * 2. Provisions its git worktree (`inherit` / `branch` / `share`) when a
   *    `WorktreeManager` is configured
   * 3. Hires the member into `SwarmStore`
   * 4. Applies its deny-by-default tool allowlist via `AgentKind.setTools`
   *    and initial model via `AgentKind.setModel`
   */
  async spawnWorker(input: SpawnWorkerInput): Promise<SpawnWorkerResult> {
    const conversationId = assertConversationId(input.conversationId);
    if (input.agent.conversationId !== conversationId) {
      throw new WorkerExtensionError(
        "CONVERSATION_MISMATCH",
        `AgentKind handle conversation "${input.agent.conversationId}" does not match "${conversationId}"`,
      );
    }
    if (
      this.#workersByConversation.has(conversationId) ||
      this.#spawningConversations.has(conversationId)
    ) {
      throw new WorkerExtensionError(
        "WORKER_ALREADY_BOUND",
        `Conversation "${conversationId}" is already bound to a swarm worker`,
      );
    }

    this.#spawningConversations.add(conversationId);
    try {
      let role: RoleSpec;
      const useRoleRegistry =
        input.roleSpec === undefined && this.#roleRegistry !== null;
      if (input.roleSpec !== undefined) {
        assertRoleSpec(input.roleSpec);
        role = cloneRoleSpec(input.roleSpec);
      } else {
        const found = this.#store.getRole(input.roleId);
        if (!found) {
          throw new WorkerExtensionError(
            "ROLE_NOT_FOUND",
            `Role "${input.roleId}" is not registered in SwarmStore`,
          );
        }
        role = useRoleRegistry
          ? this.#roleRegistry!.resolveRole(input.roleId, input.boardId).role
          : found;
      }

      const workspaceMode: WorkspaceMode = input.workspaceMode ?? role.workspaceMode;
      if (
        useRoleRegistry &&
        role.source === ROLE_SOURCE_ANVIL_STATE &&
        isReadOnlyStandingRoleId(role.roleId) &&
        workspaceMode !== "inherit"
      ) {
        throw new RoleOverrideError(
          "READ_ONLY_WORKSPACE_ESCALATION",
          `Read-only standing role "${role.roleId}" must keep workspaceMode "inherit" (received "${workspaceMode}")`,
        );
      }

      let worktree: WorktreeInfo | null = null;
      if (this.#worktreeManager !== null) {
        worktree = this.#worktreeManager.createWorktree({
          mode: workspaceMode,
          boardId: input.boardId,
          memberName: input.memberName,
          baseRef: input.baseRef,
          branchName: input.branchName,
        });
      }

      let member: SwarmMember;
      try {
        if (useRoleRegistry) {
          member = this.#roleRegistry!.hireInheritedMember({
            boardId: input.boardId,
            name: input.memberName,
            roleId: input.roleId,
            conversation: conversationId,
            workspaceMode,
            worktreePath: worktree ? worktree.path : null,
            model: input.model,
            budget: input.budget,
            meteredOptIn: input.meteredOptIn,
            joinedAt: input.joinedAt,
          });
        } else {
          member = this.#store.hireMember({
            boardId: input.boardId,
            name: input.memberName,
            roleId: input.roleId,
            roleSpec: input.roleSpec,
            conversation: conversationId,
            workspaceMode,
            worktreePath: worktree ? worktree.path : null,
            model: input.model,
            budget: input.budget,
            meteredOptIn: input.meteredOptIn,
            joinedAt: input.joinedAt,
          });
        }
      } catch (err) {
        // Roll back newly created managed worktree if hiring failed.
        if (worktree !== null && worktree.managed && this.#worktreeManager !== null) {
          try {
            this.#worktreeManager.removeWorktree({
              worktreePath: worktree.path,
              mode: worktree.mode,
              branchName: worktree.branch ?? undefined,
              deleteBranch: true,
              force: true,
            });
          } catch {
            // Preserve original hire error.
          }
        }
        throw err;
      }

      const allowedTools = computeAllowedTools(role.tools, input.availableTools);
      const initialModel = member.model ?? this.#store.getPolicy().defaultModel;
      try {
        await input.agent.setTools([...allowedTools]);
        await input.agent.setModel(initialModel);
      } catch (err) {
        try {
          this.#store.archiveMember({
            boardId: input.boardId,
            memberName: member.name,
          });
        } catch {
          // Preserve original setup error.
        }
        if (worktree !== null && worktree.managed && this.#worktreeManager !== null) {
          try {
            this.#worktreeManager.removeWorktree({
              worktreePath: worktree.path,
              mode: worktree.mode,
              branchName: worktree.branch ?? undefined,
              deleteBranch: true,
              force: true,
            });
          } catch {
            // Preserve original setup error.
          }
        }
        throw err;
      }

      const record: InternalWorkerRecord = {
        conversationId,
        boardId: input.boardId,
        memberName: member.name,
        role,
        allowedTools,
        allowedToolSet: new Set(allowedTools),
        workspaceMode,
        worktree,
        agent: input.agent,
        lastSyncedModel: initialModel,
        worktreeRemoved: false,
      };
      this.#workersByConversation.set(conversationId, record);
      this.#conversationByMemberKey.set(
        memberLookupKey(input.boardId, member.name),
        conversationId,
      );

      return {
        binding: toPublicBinding(record),
        member,
      };
    } finally {
      this.#spawningConversations.delete(conversationId);
    }
  }

  /**
   * Injects ONLY the target bot's role system prompt into its own
   * `section("anvil-swarm-role", ...)`. Unbound conversations are untouched,
   * guaranteeing zero sibling prompt bleed across concurrent bots.
   */
  injectRolePrompt(prompt: DurablePromptBuilder): boolean {
    const record = this.#workersByConversation.get(prompt.conversationId);
    if (!record) {
      return false;
    }
    const content = formatRolePromptSection(toPublicBinding(record));
    prompt.section(ROLE_PROMPT_SECTION_ID, content);
    return true;
  }

  /**
   * Re-applies the bot's deny-by-default tool allowlist via `AgentKind.setTools`.
   */
  async enforceTools(
    conversationId: string,
    agentOverride?: AgentKindHandle,
  ): Promise<readonly string[]> {
    const record = this.#workersByConversation.get(conversationId);
    if (!record) {
      throw new WorkerExtensionError(
        "WORKER_NOT_BOUND",
        `Conversation "${conversationId}" is not bound to a swarm worker`,
      );
    }
    const agent = agentOverride ?? record.agent;
    if (agent.conversationId !== conversationId) {
      throw new WorkerExtensionError(
        "CONVERSATION_MISMATCH",
        `AgentKind handle conversation "${agent.conversationId}" does not match "${conversationId}"`,
      );
    }
    const tools = [...record.allowedTools];
    await agent.setTools(tools);
    return tools;
  }

  /**
   * Deny-by-default tool gate for a bound worker conversation.
   */
  checkToolAccess(conversationId: string, toolName: string): ToolAccessDecision {
    const record = this.#workersByConversation.get(conversationId);
    if (!record) {
      return {
        allowed: false,
        toolName,
        reason: `Conversation "${conversationId}" is not bound to a swarm worker`,
      };
    }
    const canonical = canonicalizeToolId(toolName);
    if (canonical.length === 0 || !record.allowedToolSet.has(canonical)) {
      return {
        allowed: false,
        toolName: canonical || toolName,
        reason: `Tool "${toolName}" is not in role "${record.role.roleId}" allowlist`,
      };
    }
    return { allowed: true, toolName: canonical };
  }

  /**
   * Throws `WorkerExtensionError("TOOL_NOT_ALLOWED", ...)` unless `toolName`
   * is explicitly allowlisted for `conversationId`.
   */
  assertToolAllowed(conversationId: string, toolName: string): void {
    const decision = this.checkToolAccess(conversationId, toolName);
    if (!decision.allowed) {
      throw new WorkerExtensionError(
        "TOOL_NOT_ALLOWED",
        decision.reason ?? `Tool "${toolName}" is not allowed`,
      );
    }
  }

  /**
   * Pre-turn hook:
   * - Injects this bot's isolated role prompt section (when `prompt` is supplied)
   * - Enforces tool allowlist via `AgentKind.setTools`
   * - Inspects `effectiveMaxTokens` (`200000` default) and invokes
   *   `SwarmStore.recordUsage` when `deltaTokens > 0` or the limit is reached:
   *     - `onLimit: "pause"` blocks the turn and marks the member paused
   *       (appending a `kind: "budget"` alert post)
   *     - `onLimit: "fallback-local"` switches the model via
   *       `AgentKind.setModel(policy.defaultModel)` and appends the budget alert
   */
  async beforeTurn(input: PreTurnHookInput): Promise<PreTurnHookResult> {
    const lockToken = await this.#acquireTurnLock(input.conversationId);
    let keepLock = false;
    try {
      const record = this.#workersByConversation.get(input.conversationId);
      if (!record) {
        return {
          allowed: false,
          blockedReason: "worker_not_bound",
          member: null,
          effectiveLimit: 0,
          model: null,
          fallbackApplied: false,
          alertPost: null,
          promptInjected: false,
        };
      }

      const agent = input.agent ?? record.agent;
      if (agent.conversationId !== record.conversationId) {
        throw new WorkerExtensionError(
          "CONVERSATION_MISMATCH",
          `AgentKind handle conversation "${agent.conversationId}" does not match "${record.conversationId}"`,
        );
      }
      if (input.prompt && input.prompt.conversationId !== record.conversationId) {
        throw new WorkerExtensionError(
          "CONVERSATION_MISMATCH",
          `Prompt builder conversation "${input.prompt.conversationId}" does not match "${record.conversationId}"`,
        );
      }

      const currentMember = this.#store.getMember(record.boardId, record.memberName);
      if (!currentMember) {
        return {
          allowed: false,
          blockedReason: "member_not_found",
          member: null,
          effectiveLimit: 0,
          model: null,
          fallbackApplied: false,
          alertPost: null,
          promptInjected: false,
        };
      }

      const policy = this.#store.getPolicy();
      const limit = effectiveMaxTokens(currentMember.budget, policy);

      if (currentMember.archived) {
        return {
          allowed: false,
          blockedReason: "archived",
          member: currentMember,
          effectiveLimit: limit,
          model: currentMember.model,
          fallbackApplied: false,
          alertPost: null,
          promptInjected: false,
        };
      }

      if (currentMember.paused) {
        return {
          allowed: false,
          blockedReason: "paused",
          member: currentMember,
          effectiveLimit: limit,
          model: currentMember.model,
          fallbackApplied: false,
          alertPost: null,
          promptInjected: false,
        };
      }

      const deltaTokens = input.deltaTokens ?? 0;
      const needsUsageCheck =
        deltaTokens !== 0 || (limit > 0 && currentMember.tokensUsed >= limit);

      let member = currentMember;
      let alertPost: BoardPost | null = null;
      let limitReached = limit > 0 && currentMember.tokensUsed >= limit;

      if (needsUsageCheck) {
        const usageResult = this.#store.recordUsage({
          boardId: record.boardId,
          memberName: record.memberName,
          deltaTokens,
          at: input.at,
        });
        member = usageResult.member;
        alertPost = usageResult.alertPost;
        limitReached = usageResult.limitReached;
      }

      if (limitReached && member.budget.onLimit === "pause") {
        return {
          allowed: false,
          blockedReason: "budget_pause",
          member,
          effectiveLimit: limit,
          model: member.model,
          fallbackApplied: false,
          alertPost,
          promptInjected: false,
        };
      }

      // Turn will proceed: enforce isolated role prompt, tool allowlist, and
      // always synchronize the effective target model before every turn.
      const promptInjected = input.prompt ? this.injectRolePrompt(input.prompt) : false;
      await agent.setTools([...record.allowedTools]);

      let fallbackApplied = false;
      let targetModel: string = member.model ?? policy.defaultModel;
      if (limitReached && member.budget.onLimit === "fallback-local") {
        targetModel = policy.defaultModel;
        fallbackApplied = true;
      } else if (member.fallbackActive) {
        targetModel = policy.defaultModel;
        fallbackApplied = true;
      }

      await agent.setModel(targetModel);
      record.lastSyncedModel = targetModel;

      keepLock = true;
      return {
        allowed: true,
        member,
        effectiveLimit: limit,
        model: targetModel,
        fallbackApplied,
        alertPost,
        promptInjected,
        turnToken: lockToken,
        releaseTurn: () => {
          this.#releaseTurnLockByToken(input.conversationId, lockToken);
        },
      };
    } finally {
      if (!keepLock) {
        this.#releaseTurnLockByToken(input.conversationId, lockToken);
      }
    }
  }

  /**
   * Post-turn usage hook: records completed turn tokens via `SwarmStore.recordUsage`,
   * immediately switches `AgentKind.setModel` if `fallback-local` triggers, and
   * releases strictly the owning turn's FIFO lock token.
   */
  async afterTurn(input: PostTurnHookInput): Promise<PostTurnHookResult> {
    const record = this.#workersByConversation.get(input.conversationId);
    if (!record) {
      throw new WorkerExtensionError(
        "WORKER_NOT_BOUND",
        `Conversation "${input.conversationId}" is not bound to a swarm worker`,
      );
    }

    const agent = input.agent ?? record.agent;
    if (agent.conversationId !== record.conversationId) {
      throw new WorkerExtensionError(
        "CONVERSATION_MISMATCH",
        `AgentKind handle conversation "${agent.conversationId}" does not match "${record.conversationId}"`,
      );
    }

    const tokenToRelease =
      input.turnToken !== undefined
        ? input.turnToken
        : this.#getActiveLockToken(input.conversationId);

    try {
      const usage = this.#store.recordUsage({
        boardId: record.boardId,
        memberName: record.memberName,
        deltaTokens: input.deltaTokens,
        at: input.at,
      });

      let modelSwitchedTo: string | null = null;
      if (usage.limitReached && usage.member.budget.onLimit === "fallback-local") {
        const fallbackModel = this.#store.getPolicy().defaultModel;
        await agent.setModel(fallbackModel);
        record.lastSyncedModel = fallbackModel;
        modelSwitchedTo = fallbackModel;
      }

      return { usage, modelSwitchedTo };
    } finally {
      if (tokenToRelease > 0) {
        this.#releaseTurnLockByToken(input.conversationId, tokenToRelease);
      }
    }
  }

  /**
   * Retires a bound worker. When `removeWorktree: true` is passed for a managed
   * `branch`/`share` worktree, cleanup fails closed on dirty or unmerged state
   * unless `force: true` is explicitly set (leaving the worker intact on failure).
   */
  retireWorker(input: RetireWorkerInput): RetireWorkerResult {
    const record = this.#workersByConversation.get(input.conversationId);
    if (!record) {
      return {
        unbound: false,
        member: null,
        worktreeRemoval: null,
      };
    }

    let worktreeRemoval: RemoveWorktreeResult | null = null;
    if (input.removeWorktree && record.worktree !== null && !record.worktreeRemoved) {
      if (this.#worktreeManager === null) {
        throw new WorkerExtensionError(
          "WORKTREE_MANAGER_REQUIRED",
          "Cannot remove worktree without a configured WorktreeManager",
        );
      }
      worktreeRemoval = this.#worktreeManager.removeWorktree({
        worktreePath: record.worktree.path,
        mode: record.worktree.mode,
        baseRef: input.baseRef ?? record.worktree.baseRef,
        branchName: record.worktree.branch ?? undefined,
        deleteBranch: input.deleteBranch,
        force: input.force,
      });
      if (worktreeRemoval.removed) {
        record.worktreeRemoved = true;
      }
    }

    let member: SwarmMember | null = null;
    if (input.archiveMember) {
      const existing = this.#store.getMember(record.boardId, record.memberName);
      if (existing) {
        member = this.#store.archiveMember({
          boardId: record.boardId,
          memberName: record.memberName,
        });
      }
    } else {
      member = this.#store.getMember(record.boardId, record.memberName) ?? null;
    }

    this.#workersByConversation.delete(input.conversationId);
    this.#conversationByMemberKey.delete(
      memberLookupKey(record.boardId, record.memberName),
    );
    this.releaseTurnLock(input.conversationId);
    return {
      unbound: true,
      member,
      worktreeRemoval,
    };
  }
}

/**
 * Convenience factory creating a typed `@earendil-works/pi-durable`-compatible
 * `SwarmWorkerExtension` instance.
 */
export function createSwarmWorkerExtension(
  options: SwarmWorkerExtensionOptions,
): SwarmWorkerExtension {
  return new SwarmWorkerExtension(options);
}
