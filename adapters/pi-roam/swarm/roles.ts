/**
 * `anvil.state` standing role inheritance (`@prd-lead`, `@implementer`,
 * `@verifier`, `@monitor`), fail-closed project/swarm single-field override
 * resolution, and idempotent auto-creation of PRD-linked `SwarmBoard`s.
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { createHash } from "node:crypto";

import {
  CONTRACT_LIMITS,
  ROLE_SOURCE_ANVIL_STATE,
  assertAnvilStateLink,
  assertRoleBudget,
  assertRoleSpec,
} from "./contract.ts";
import type {
  AnvilStateLink,
  BudgetLimitAction,
  MemoryScope,
  PolicyConfig,
  ResolvedPolicyConfig,
  RoleBudget,
  RoleSpec,
  SwarmBoard,
  SwarmMember,
  WorkspaceMode,
} from "./contract.ts";
import {
  DEFAULT_POLICY_CONFIG,
  PolicyViolationError,
  assertModelAllowed,
  assertPolicyEnforceable,
  createDefaultRoleBudget,
} from "./policy.ts";
import type { HireMemberInput, SwarmStore } from "./server.ts";

export const STANDING_ROLE_IDS = Object.freeze([
  "prd-lead",
  "implementer",
  "verifier",
  "monitor",
] as const);

export type StandingRoleId = (typeof STANDING_ROLE_IDS)[number];

export const READ_ONLY_STANDING_ROLE_IDS = Object.freeze([
  "prd-lead",
  "verifier",
  "monitor",
] as const);

export type ReadOnlyStandingRoleId =
  (typeof READ_ONLY_STANDING_ROLE_IDS)[number];

export const DEFAULT_MONITOR_INTERVAL_SECONDS =
  CONTRACT_LIMITS.monitorIntervalDefaultSeconds;

const READ_ONLY_ROLE_ID_SET = new Set<string>(READ_ONLY_STANDING_ROLE_IDS);

export const STANDING_ROLE_TOOLS = Object.freeze({
  "prd-lead": Object.freeze([
    "read",
    "grep",
    "find",
    "ls",
    "anvil-rs:status",
    "anvil-rs:list_tasks",
    "anvil-rs:get_task",
    "anvil-rs:add_task",
    "anvil-rs:parse_prd",
    "anvil-rs:show_prd",
    "anvil-rs:ask",
    "swarm:read_board",
    "swarm:post_board",
  ] as const),
  implementer: Object.freeze([
    "read",
    "grep",
    "find",
    "ls",
    "write",
    "edit",
    "bash",
    "anvil-rs:status",
    "anvil-rs:list_tasks",
    "anvil-rs:get_task",
    "anvil-rs:get_packet",
    "anvil-rs:claim",
    "anvil-rs:submit",
    "anvil-rs:release",
    "swarm:read_board",
    "swarm:post_board",
  ] as const),
  verifier: Object.freeze([
    "read",
    "grep",
    "find",
    "ls",
    "test_runner",
    "anvil-rs:status",
    "anvil-rs:list_tasks",
    "anvil-rs:get_task",
    "anvil-rs:get_packet",
    "anvil-rs:show_prd",
    "swarm:read_board",
    "swarm:post_board",
  ] as const),
  monitor: Object.freeze([
    "anvil-rs:status",
    "anvil-rs:list_tasks",
    "swarm:read_board",
    "swarm:post_board",
  ] as const),
});

export const CANONICAL_TOOL_IDS = Object.freeze(
  Array.from(
    new Set<string>([
      ...STANDING_ROLE_TOOLS["prd-lead"],
      ...STANDING_ROLE_TOOLS.implementer,
      ...STANDING_ROLE_TOOLS.verifier,
      ...STANDING_ROLE_TOOLS.monitor,
    ]),
  ),
);

export const TOOL_ID_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  read_file: "read",
  write_file: "write",
  edit_file: "edit",
  run_command: "bash",
  shell: "bash",
  run_tests: "test_runner",
});

/**
 * Normalizes a tool identifier (including legacy aliases such as `read_file` ->
 * `read` or `run_tests` -> `test_runner`) into its canonical `anvil.swarm` /
 * Pi tool ID.
 */
export function canonicalizeToolId(toolName: string): string {
  const trimmed = toolName.trim();
  if (trimmed.length === 0) {
    return "";
  }
  return Object.prototype.hasOwnProperty.call(TOOL_ID_ALIASES, trimmed)
    ? TOOL_ID_ALIASES[trimmed]
    : trimmed;
}

/**
 * Canonicalizes and deduplicates a list of tool identifiers while preserving
 * first-appearance order.
 */
export function canonicalizeToolList(tools: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of tools) {
    if (typeof raw !== "string") {
      continue;
    }
    const canonical = canonicalizeToolId(raw);
    if (canonical.length === 0 || seen.has(canonical)) {
      continue;
    }
    seen.add(canonical);
    out.push(canonical);
  }
  return out;
}

export type RoleOverrideErrorCode =
  | "INVALID_OVERRIDE"
  | "IMMUTABLE_FIELD"
  | "UNKNOWN_OVERRIDE_FIELD"
  | "READ_ONLY_TOOL_ESCALATION"
  | "READ_ONLY_WORKSPACE_ESCALATION"
  | "ROLE_NOT_FOUND"
  | "INVALID_PRD_INIT_INPUT";

export class RoleOverrideError extends Error {
  readonly code: RoleOverrideErrorCode;

  constructor(code: RoleOverrideErrorCode, message: string) {
    super(message);
    this.name = "RoleOverrideError";
    this.code = code;
  }
}

export interface RoleBudgetOverride {
  allowedProviders?: readonly string[];
  maxTokens?: number;
  onLimit?: BudgetLimitAction;
}

export interface RoleFieldOverride {
  title?: string;
  instructions?: string;
  tools?: readonly string[];
  workspaceMode?: WorkspaceMode;
  model?: string | null;
  budget?: RoleBudgetOverride;
  wakeOn?: readonly string[];
  memoryScope?: MemoryScope;
  meteredOptIn?: boolean;
}

export interface ResolveRoleOverridesOptions {
  policy?: PolicyConfig;
  projectOverride?: RoleFieldOverride;
  swarmOverride?: RoleFieldOverride;
}

export interface ResolvedRole {
  role: RoleSpec;
  baseSource: string;
  hasOverrides: boolean;
  overriddenFields: string[];
  overridesByLayer: {
    project: string[];
    swarm: string[];
  };
}

export interface PrdBoardInitInput {
  projectId: string;
  prdId: string;
  revision?: number;
  prdPath?: string;
  goal?: string;
  boardId?: string;
  openDecisions?: number;
  readyTasks?: number;
  activeClaims?: number;
  lastEventSeq?: number;
}

export interface PrdBoardInitResult {
  created: boolean;
  skippedByPolicy: boolean;
  boardId: string | null;
  board: SwarmBoard | null;
  prdPath: string | null;
  roles: RoleSpec[];
}

export type HireInheritedMemberInput = Omit<HireMemberInput, "roleSpec">;

const ALLOWED_OVERRIDE_KEYS = new Set<string>([
  "title",
  "instructions",
  "tools",
  "workspaceMode",
  "model",
  "budget",
  "wakeOn",
  "memoryScope",
  "meteredOptIn",
]);

const IMMUTABLE_ROLE_KEYS = new Set<string>(["roleId", "source"]);

const ALLOWED_BUDGET_OVERRIDE_KEYS = new Set<string>([
  "allowedProviders",
  "maxTokens",
  "onLimit",
]);

const MAX_BOARD_ID_LEN = 128;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function cloneBudget(budget: RoleBudget): RoleBudget {
  return {
    ...budget,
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

function cloneOverride(override: RoleFieldOverride): RoleFieldOverride {
  const cloned: RoleFieldOverride = {};
  if (override.title !== undefined) {
    cloned.title = override.title;
  }
  if (override.instructions !== undefined) {
    cloned.instructions = override.instructions;
  }
  if (override.tools !== undefined) {
    cloned.tools = [...override.tools];
  }
  if (override.workspaceMode !== undefined) {
    cloned.workspaceMode = override.workspaceMode;
  }
  if (override.model !== undefined) {
    cloned.model = override.model;
  }
  if (override.budget !== undefined) {
    const budget: RoleBudgetOverride = {};
    if (override.budget.allowedProviders !== undefined) {
      budget.allowedProviders = [...override.budget.allowedProviders];
    }
    if (override.budget.maxTokens !== undefined) {
      budget.maxTokens = override.budget.maxTokens;
    }
    if (override.budget.onLimit !== undefined) {
      budget.onLimit = override.budget.onLimit;
    }
    cloned.budget = budget;
  }
  if (override.wakeOn !== undefined) {
    cloned.wakeOn = [...override.wakeOn];
  }
  if (override.memoryScope !== undefined) {
    cloned.memoryScope = override.memoryScope;
  }
  if (override.meteredOptIn !== undefined) {
    cloned.meteredOptIn = override.meteredOptIn;
  }
  return cloned;
}

/**
 * Returns true if `roleId` is one of the four standing `anvil.state` roles.
 */
export function isStandingRoleId(roleId: string): roleId is StandingRoleId {
  return (STANDING_ROLE_IDS as readonly string[]).includes(roleId);
}

/**
 * Returns true if `roleId` is a standing read-only role (`prd-lead`,
 * `verifier`, or `monitor`).
 */
export function isReadOnlyStandingRoleId(
  roleId: string,
): roleId is ReadOnlyStandingRoleId {
  return READ_ONLY_ROLE_ID_SET.has(roleId);
}

function buildStandingRoleBlueprint(
  roleId: StandingRoleId,
  resolved: ResolvedPolicyConfig,
): RoleSpec {
  const budget = createDefaultRoleBudget(resolved);
  const monitorInterval = resolved.monitorIntervalSeconds;

  switch (roleId) {
    case "prd-lead":
      return assertRoleSpec({
        roleId: "prd-lead",
        title: "PRD Lead",
        source: ROLE_SOURCE_ANVIL_STATE,
        instructions:
          "Author and refine PRDs, resolve open product/architecture questions, and plan zero-conflict task waves via anvil-rs. Operate in read-only code posture and coordinate strictly through Agent Message Board @mentions.",
        tools: [...STANDING_ROLE_TOOLS["prd-lead"]],
        workspaceMode: "inherit",
        model: resolved.defaultModel,
        budget,
        wakeOn: [
          "@prd-lead",
          "@all",
          "prd.created",
          "prd.updated",
          "decision.opened",
        ],
        memoryScope: "project",
      });

    case "implementer":
      return assertRoleSpec({
        roleId: "implementer",
        title: "Implementer",
        source: ROLE_SOURCE_ANVIL_STATE,
        instructions:
          "Claim assigned anvil-rs tasks inside an isolated git worktree (branch or share), implement changes with tests, run verification commands, submit evidence via anvil-rs, and post concise handoffs on the Agent Message Board.",
        tools: [...STANDING_ROLE_TOOLS.implementer],
        workspaceMode: "branch",
        model: resolved.defaultModel,
        budget,
        wakeOn: ["@implementer", "@all", "task.assigned", "review.requested"],
        memoryScope: "swarm",
      });

    case "verifier":
      return assertRoleSpec({
        roleId: "verifier",
        title: "Verifier",
        source: ROLE_SOURCE_ANVIL_STATE,
        instructions:
          "Verify frozen commits, acceptance criteria, security invariants, and clean-copy test proofs in read-only posture without mutating repository files. Post structured review verdicts on the Agent Message Board.",
        tools: [...STANDING_ROLE_TOOLS.verifier],
        workspaceMode: "inherit",
        model: resolved.defaultModel,
        budget,
        wakeOn: ["@verifier", "@all", "task.submitted", "review.requested"],
        memoryScope: "swarm",
      });

    case "monitor":
      return assertRoleSpec({
        roleId: "monitor",
        title: "Stall Monitor",
        source: ROLE_SOURCE_ANVIL_STATE,
        instructions: `Monitor board activity and anvil-rs task status in read-only posture on a ${monitorInterval}s interval plus immediate wakeups on budget or stall alerts. Nudge only the single stalled member blocking progress.`,
        tools: [...STANDING_ROLE_TOOLS.monitor],
        workspaceMode: "inherit",
        model: resolved.defaultModel,
        budget,
        wakeOn: [
          "@monitor",
          "@all",
          "budget.limit",
          "swarm.stalled",
          `timer:${monitorInterval}s`,
        ],
        memoryScope: "swarm",
      });
  }
}

/**
 * Builds a single standing `anvil.state` role blueprint for the given
 * `roleId`, inheriting defaults (`defaultModel`, `allowedProviders`,
 * `defaultMaxTokens`, `defaultOnLimit`, `monitorIntervalSeconds`) from
 * `policy`.
 */
export function createStandingRoleBlueprint(
  roleId: StandingRoleId,
  policy: PolicyConfig = DEFAULT_POLICY_CONFIG,
): RoleSpec {
  const resolved: ResolvedPolicyConfig = assertPolicyEnforceable(policy);
  return buildStandingRoleBlueprint(roleId, resolved);
}

/**
 * Contributes all four standing `anvil.state` role blueprints (`prd-lead`,
 * `implementer`, `verifier`, `monitor`) derived from `policy`.
 */
export function createStandingRoles(
  policy: PolicyConfig = DEFAULT_POLICY_CONFIG,
): RoleSpec[] {
  const resolved = assertPolicyEnforceable(policy);
  return STANDING_ROLE_IDS.map((roleId) =>
    buildStandingRoleBlueprint(roleId, resolved),
  );
}

/**
 * Seeds the four standing `anvil.state` role blueprints into `store` at the
 * Project Workspace Place. Idempotent by default (`overwrite: false` preserves
 * already-registered roles).
 */
export function seedStandingRoles(
  store: SwarmStore,
  options?: { overwrite?: boolean },
): RoleSpec[] {
  const overwrite = options?.overwrite ?? false;
  const standing = createStandingRoles(store.getPolicy());
  const result: RoleSpec[] = [];

  for (const role of standing) {
    const existing = store.getRole(role.roleId);
    if (!existing || overwrite) {
      result.push(store.putRole(role));
    } else {
      result.push(existing);
    }
  }
  return result;
}

function validateOverrideObject(
  override: unknown,
  layer: "project" | "swarm",
): RoleFieldOverride {
  if (!isPlainObject(override)) {
    throw new RoleOverrideError(
      "INVALID_OVERRIDE",
      `${layer} role override must be a plain JSON object`,
    );
  }

  for (const key of Object.keys(override)) {
    if (IMMUTABLE_ROLE_KEYS.has(key)) {
      throw new RoleOverrideError(
        "IMMUTABLE_FIELD",
        `${layer} role override cannot modify immutable field "${key}"`,
      );
    }
    if (!ALLOWED_OVERRIDE_KEYS.has(key)) {
      throw new RoleOverrideError(
        "UNKNOWN_OVERRIDE_FIELD",
        `${layer} role override contains unknown property "${key}"`,
      );
    }
  }

  if (override.meteredOptIn !== undefined && typeof override.meteredOptIn !== "boolean") {
    throw new RoleOverrideError(
      "INVALID_OVERRIDE",
      `${layer} role override field "meteredOptIn" must be a boolean`,
    );
  }

  if (override.budget !== undefined) {
    if (!isPlainObject(override.budget)) {
      throw new RoleOverrideError(
        "INVALID_OVERRIDE",
        `${layer} role override field "budget" must be a plain JSON object`,
      );
    }
    for (const key of Object.keys(override.budget)) {
      if (!ALLOWED_BUDGET_OVERRIDE_KEYS.has(key)) {
        throw new RoleOverrideError(
          "UNKNOWN_OVERRIDE_FIELD",
          `${layer} role override contains unknown budget property "${key}"`,
        );
      }
    }
  }

  return override as RoleFieldOverride;
}

function applyLayerOverride(
  current: RoleSpec,
  override: RoleFieldOverride,
  layer: "project" | "swarm",
): { next: RoleSpec; fields: string[] } {
  const validated = validateOverrideObject(override, layer);
  const next = cloneRole(current);
  const fields: string[] = [];

  if (validated.title !== undefined) {
    next.title = validated.title;
    fields.push("title");
  }
  if (validated.instructions !== undefined) {
    next.instructions = validated.instructions;
    fields.push("instructions");
  }
  if (validated.tools !== undefined) {
    if (!Array.isArray(validated.tools)) {
      throw new RoleOverrideError(
        "INVALID_OVERRIDE",
        `${layer} role override field "tools" must be an array of strings`,
      );
    }
    for (const tool of validated.tools) {
      if (typeof tool !== "string") {
        throw new RoleOverrideError(
          "INVALID_OVERRIDE",
          `${layer} role override field "tools" must be an array of strings`,
        );
      }
    }
    next.tools = canonicalizeToolList(validated.tools);
    fields.push("tools");
  }
  if (validated.workspaceMode !== undefined) {
    next.workspaceMode = validated.workspaceMode;
    fields.push("workspaceMode");
  }
  if (validated.model !== undefined) {
    next.model = validated.model;
    fields.push("model");
  }
  if (validated.budget !== undefined) {
    if (validated.budget.allowedProviders !== undefined) {
      if (!Array.isArray(validated.budget.allowedProviders)) {
        throw new RoleOverrideError(
          "INVALID_OVERRIDE",
          `${layer} role override field "budget.allowedProviders" must be an array of strings`,
        );
      }
      next.budget.allowedProviders = [...validated.budget.allowedProviders];
      fields.push("budget.allowedProviders");
    }
    if (validated.budget.maxTokens !== undefined) {
      next.budget.maxTokens = validated.budget.maxTokens;
      fields.push("budget.maxTokens");
    }
    if (validated.budget.onLimit !== undefined) {
      next.budget.onLimit = validated.budget.onLimit;
      fields.push("budget.onLimit");
    }
  }
  if (validated.wakeOn !== undefined) {
    if (!Array.isArray(validated.wakeOn)) {
      throw new RoleOverrideError(
        "INVALID_OVERRIDE",
        `${layer} role override field "wakeOn" must be an array of strings`,
      );
    }
    next.wakeOn = [...validated.wakeOn];
    fields.push("wakeOn");
  }
  if (validated.memoryScope !== undefined) {
    next.memoryScope = validated.memoryScope;
    fields.push("memoryScope");
  }

  fields.sort();
  return { next, fields };
}

function assertReadOnlyPostureIntact(
  baseRole: RoleSpec,
  effectiveRole: RoleSpec,
): void {
  if (
    baseRole.source !== ROLE_SOURCE_ANVIL_STATE ||
    !isReadOnlyStandingRoleId(baseRole.roleId)
  ) {
    return;
  }

  if (effectiveRole.workspaceMode !== "inherit") {
    throw new RoleOverrideError(
      "READ_ONLY_WORKSPACE_ESCALATION",
      `Read-only standing role "${baseRole.roleId}" must keep workspaceMode "inherit" (received "${effectiveRole.workspaceMode}")`,
    );
  }

  const allowedReadOnlyTools = new Set<string>(
    STANDING_ROLE_TOOLS[baseRole.roleId],
  );
  for (const tool of effectiveRole.tools) {
    const canonical = canonicalizeToolId(tool);
    if (!allowedReadOnlyTools.has(canonical)) {
      throw new RoleOverrideError(
        "READ_ONLY_TOOL_ESCALATION",
        `Tool "${tool}" is not allowed for read-only standing role "${baseRole.roleId}"`,
      );
    }
  }
}

function assertBudgetProvidersWithinPolicy(
  budget: RoleBudget,
  policy: ResolvedPolicyConfig,
): void {
  for (const provider of budget.allowedProviders) {
    if (!policy.allowedProviders.includes(provider)) {
      throw new PolicyViolationError(
        "PROVIDER_NOT_ALLOWED",
        `Role budget provider "${provider}" is not in policy.allowedProviders`,
      );
    }
  }
}

function resolveEffectiveMeteredOptIn(
  projectOverride?: RoleFieldOverride,
  swarmOverride?: RoleFieldOverride,
  hireInput?: { model?: string | null; meteredOptIn?: boolean },
): boolean {
  if (hireInput !== undefined) {
    if (hireInput.meteredOptIn !== undefined) {
      return hireInput.meteredOptIn === true;
    }
    if (hireInput.model !== undefined) {
      return false;
    }
  }

  if (swarmOverride?.meteredOptIn !== undefined) {
    return swarmOverride.meteredOptIn === true;
  }
  if (swarmOverride?.model !== undefined) {
    return false;
  }

  return projectOverride?.meteredOptIn === true;
}

/**
 * Resolves a base `RoleSpec` with optional project-level and swarm-level
 * single-field overrides without mutating or duplicating `baseRole`.
 *
 * Preserves `baseRole.source` provenance (e.g. `"anvil.state"`), tracks all
 * overridden fields per layer, and fails closed on invalid schema fields,
 * immutable field overrides, read-only posture escalations, or policy
 * allowlist / metered-provider violations.
 */
export function resolveRoleOverrides(
  baseRole: RoleSpec,
  options: ResolveRoleOverridesOptions = {},
): ResolvedRole {
  assertRoleSpec(baseRole);
  const policy = assertPolicyEnforceable(
    options.policy ?? DEFAULT_POLICY_CONFIG,
  );

  let current = cloneRole(baseRole);
  let projectFields: string[] = [];
  let swarmFields: string[] = [];

  if (options.projectOverride !== undefined) {
    const applied = applyLayerOverride(
      current,
      options.projectOverride,
      "project",
    );
    current = applied.next;
    projectFields = applied.fields;
  }

  if (options.swarmOverride !== undefined) {
    const applied = applyLayerOverride(current, options.swarmOverride, "swarm");
    current = applied.next;
    swarmFields = applied.fields;
  }

  // Strictly preserve base provenance and role identity.
  current.roleId = baseRole.roleId;
  current.source = baseRole.source;

  assertRoleSpec(current);
  assertReadOnlyPostureIntact(baseRole, current);
  assertBudgetProvidersWithinPolicy(current.budget, policy);

  const meteredOptIn = resolveEffectiveMeteredOptIn(
    options.projectOverride,
    options.swarmOverride,
  );

  const modelToCheck = current.model ?? policy.defaultModel;
  assertModelAllowed(modelToCheck, policy, {
    budget: current.budget,
    meteredOptIn,
  });

  const mergedFields: string[] = [];
  const seen = new Set<string>();
  for (const field of [...projectFields, ...swarmFields]) {
    if (!seen.has(field)) {
      seen.add(field);
      mergedFields.push(field);
    }
  }
  mergedFields.sort();

  return {
    role: current,
    baseSource: baseRole.source,
    hasOverrides: mergedFields.length > 0,
    overriddenFields: mergedFields,
    overridesByLayer: {
      project: projectFields,
      swarm: swarmFields,
    },
  };
}

function sanitizeBoardIdSlug(value: string, maxLen: number): string {
  const cleaned = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned.slice(0, maxLen).replace(/-+$/g, "");
}

/**
 * Builds a deterministic, collision-resistant, `WorktreeManager`-safe board
 * identifier (`<= 64` ASCII chars matching `/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/`
 * with no `..`) for a `(projectId, prdId)` pair.
 */
export function buildPrdBoardId(projectId: string, prdId: string): string {
  const trimmedProject = typeof projectId === "string" ? projectId.trim() : "";
  const trimmedPrd = typeof prdId === "string" ? prdId.trim() : "";
  if (
    trimmedProject.length === 0 ||
    trimmedProject !== projectId ||
    trimmedPrd.length === 0 ||
    trimmedPrd !== prdId
  ) {
    throw new RoleOverrideError(
      "INVALID_PRD_INIT_INPUT",
      "projectId and prdId must be non-empty trimmed strings",
    );
  }
  const digest = createHash("sha256")
    .update(
      `${trimmedProject.length}:${trimmedProject}\0${trimmedPrd.length}:${trimmedPrd}`,
    )
    .digest("hex")
    .slice(0, 24);
  const projectSlug = sanitizeBoardIdSlug(trimmedProject, 16);
  const prdSlug = sanitizeBoardIdSlug(trimmedPrd, 16);
  const slugParts = [projectSlug, prdSlug].filter((s) => s.length > 0);
  return slugParts.length > 0
    ? `prd-${slugParts.join("-")}-${digest}`
    : `prd-${digest}`;
}

/**
 * Automatically creates (or returns idempotently) a linked `SwarmBoard` when
 * initializing a new PRD in a bench.
 *
 * - Respects `policy.autoCreateBoardOnPrdInit` (no-ops when `false`).
 * - Seeds standing `anvil.state` role blueprints into `store` so they are
 *   immediately available for hiring.
 * - Starts ZERO bots (`members: []`) until explicitly hired.
 * - Idempotent across repeated calls for the same `(projectId, prdId)`.
 */
export function ensurePrdSwarmBoard(
  store: SwarmStore,
  input: PrdBoardInitInput,
): PrdBoardInitResult {
  if (!isPlainObject(input)) {
    throw new RoleOverrideError(
      "INVALID_PRD_INIT_INPUT",
      "PRD initialization input must be a plain object",
    );
  }

  let prdPath: string | null = null;
  if (input.prdPath !== undefined) {
    if (
      typeof input.prdPath !== "string" ||
      input.prdPath.trim().length === 0 ||
      input.prdPath.trim() !== input.prdPath
    ) {
      throw new RoleOverrideError(
        "INVALID_PRD_INIT_INPUT",
        "prdPath must be a non-empty trimmed string when provided",
      );
    }
    prdPath = input.prdPath;
  }

  const stateLink: AnvilStateLink = assertAnvilStateLink({
    projectId: input.projectId,
    prdId: input.prdId,
    revision: input.revision ?? 1,
    openDecisions: input.openDecisions ?? 0,
    readyTasks: input.readyTasks ?? 0,
    activeClaims: input.activeClaims ?? 0,
    lastEventSeq: input.lastEventSeq ?? 0,
  });

  const policy = store.getPolicy();
  const roles = seedStandingRoles(store);

  if (!policy.autoCreateBoardOnPrdInit) {
    return {
      created: false,
      skippedByPolicy: true,
      boardId: null,
      board: null,
      prdPath,
      roles,
    };
  }

  const targetBoardId =
    input.boardId ?? buildPrdBoardId(stateLink.projectId, stateLink.prdId);

  const existingById = store.getBoard(targetBoardId);
  if (existingById) {
    if (
      existingById.stateLink &&
      existingById.stateLink.projectId === stateLink.projectId &&
      existingById.stateLink.prdId === stateLink.prdId
    ) {
      return {
        created: false,
        skippedByPolicy: false,
        boardId: targetBoardId,
        board: existingById,
        prdPath,
        roles,
      };
    }
    throw new RoleOverrideError(
      "INVALID_PRD_INIT_INPUT",
      `Board "${targetBoardId}" already exists and is not linked to ${stateLink.projectId}/${stateLink.prdId}`,
    );
  }

  for (const entry of store.listBoards()) {
    if (
      entry.board.stateLink &&
      entry.board.stateLink.projectId === stateLink.projectId &&
      entry.board.stateLink.prdId === stateLink.prdId
    ) {
      return {
        created: false,
        skippedByPolicy: false,
        boardId: entry.boardId,
        board: entry.board,
        prdPath,
        roles,
      };
    }
  }

  const defaultGoal =
    prdPath !== null
      ? `PRD ${stateLink.prdId} (rev ${stateLink.revision}, ${prdPath})`
      : `PRD ${stateLink.prdId} (rev ${stateLink.revision})`;

  const board = store.createBoard({
    boardId: targetBoardId,
    goal: input.goal ?? defaultGoal,
    status: "active",
    members: [],
    posts: [],
    stateLink,
  });

  return {
    created: true,
    skippedByPolicy: false,
    boardId: targetBoardId,
    board,
    prdPath,
    roles,
  };
}

/**
 * Project Workspace Place role inheritance manager.
 *
 * Keeps a single canonical base `RoleSpec` per `roleId` in `SwarmStore` while
 * storing sparse project-level and per-swarm overrides separately, so
 * single-field overrides never mutate or duplicate base blueprints.
 */
export class RoleInheritanceRegistry {
  #store: SwarmStore;
  #projectOverrides = new Map<string, RoleFieldOverride>();
  #swarmOverrides = new Map<string, Map<string, RoleFieldOverride>>();

  constructor(store: SwarmStore, options?: { seedStanding?: boolean }) {
    this.#store = store;
    if (options?.seedStanding !== false) {
      seedStandingRoles(this.#store);
    }
  }

  #requireBaseRole(roleId: string): RoleSpec {
    const base = this.#store.getRole(roleId);
    if (!base) {
      throw new RoleOverrideError(
        "ROLE_NOT_FOUND",
        `Base role "${roleId}" is not registered in SwarmStore`,
      );
    }
    return base;
  }

  getProjectOverride(roleId: string): RoleFieldOverride | undefined {
    const existing = this.#projectOverrides.get(roleId);
    return existing ? cloneOverride(existing) : undefined;
  }

  setProjectOverride(
    roleId: string,
    override: RoleFieldOverride,
  ): ResolvedRole {
    const base = this.#requireBaseRole(roleId);
    const resolved = resolveRoleOverrides(base, {
      policy: this.#store.getPolicy(),
      projectOverride: override,
    });

    // Also verify all existing swarm overrides for this role remain valid
    // under the new project override before committing.
    for (const [, roleMap] of this.#swarmOverrides.entries()) {
      const swarmOverride = roleMap.get(roleId);
      if (swarmOverride !== undefined) {
        resolveRoleOverrides(base, {
          policy: this.#store.getPolicy(),
          projectOverride: override,
          swarmOverride,
        });
      }
    }

    this.#projectOverrides.set(roleId, cloneOverride(override));
    return resolved;
  }

  clearProjectOverride(roleId: string): boolean {
    if (!this.#projectOverrides.has(roleId)) {
      return false;
    }
    const base = this.#store.getRole(roleId);
    if (base) {
      const policy = this.#store.getPolicy();
      for (const [, roleMap] of this.#swarmOverrides.entries()) {
        const swarmOverride = roleMap.get(roleId);
        if (swarmOverride !== undefined) {
          resolveRoleOverrides(base, {
            policy,
            swarmOverride,
          });
        }
      }
    }
    return this.#projectOverrides.delete(roleId);
  }

  getSwarmOverride(
    boardId: string,
    roleId: string,
  ): RoleFieldOverride | undefined {
    const existing = this.#swarmOverrides.get(boardId)?.get(roleId);
    return existing ? cloneOverride(existing) : undefined;
  }

  setSwarmOverride(
    boardId: string,
    roleId: string,
    override: RoleFieldOverride,
  ): ResolvedRole {
    if (
      typeof boardId !== "string" ||
      boardId.trim().length === 0 ||
      boardId.trim() !== boardId ||
      boardId.length > MAX_BOARD_ID_LEN
    ) {
      throw new RoleOverrideError(
        "INVALID_OVERRIDE",
        `boardId must be a non-empty trimmed string of length 1..${MAX_BOARD_ID_LEN}`,
      );
    }
    const base = this.#requireBaseRole(roleId);
    const projectOverride = this.#projectOverrides.get(roleId);
    const resolved = resolveRoleOverrides(base, {
      policy: this.#store.getPolicy(),
      projectOverride,
      swarmOverride: override,
    });

    let boardMap = this.#swarmOverrides.get(boardId);
    if (!boardMap) {
      boardMap = new Map<string, RoleFieldOverride>();
      this.#swarmOverrides.set(boardId, boardMap);
    }
    boardMap.set(roleId, cloneOverride(override));
    return resolved;
  }

  clearSwarmOverride(boardId: string, roleId: string): boolean {
    const boardMap = this.#swarmOverrides.get(boardId);
    if (!boardMap) {
      return false;
    }
    const deleted = boardMap.delete(roleId);
    if (boardMap.size === 0) {
      this.#swarmOverrides.delete(boardId);
    }
    return deleted;
  }

  #resolveBaseRole(
    base: RoleSpec,
    policy: ResolvedPolicyConfig,
    boardId?: string,
  ): ResolvedRole {
    const projectOverride = this.#projectOverrides.get(base.roleId);
    const swarmOverride =
      boardId !== undefined
        ? this.#swarmOverrides.get(boardId)?.get(base.roleId)
        : undefined;

    return resolveRoleOverrides(base, {
      policy,
      projectOverride,
      swarmOverride,
    });
  }

  resolveRole(roleId: string, boardId?: string): ResolvedRole {
    const base = this.#requireBaseRole(roleId);
    return this.#resolveBaseRole(base, this.#store.getPolicy(), boardId);
  }

  listResolvedRoles(boardId?: string): ResolvedRole[] {
    const policy = this.#store.getPolicy();
    return this.#store
      .listRoles()
      .map((role) => this.#resolveBaseRole(role, policy, boardId));
  }

  ensurePrdBoard(input: PrdBoardInitInput): PrdBoardInitResult {
    return ensurePrdSwarmBoard(this.#store, input);
  }

  hireInheritedMember(input: HireInheritedMemberInput): SwarmMember {
    const base = this.#requireBaseRole(input.roleId);
    const policy = this.#store.getPolicy();
    const resolved = this.#resolveBaseRole(base, policy, input.boardId);
    const projectOverride = this.#projectOverrides.get(input.roleId);
    const swarmOverride = this.#swarmOverrides
      .get(input.boardId)
      ?.get(input.roleId);

    const effectiveWorkspaceMode =
      input.workspaceMode ?? resolved.role.workspaceMode;
    assertReadOnlyPostureIntact(base, {
      ...resolved.role,
      workspaceMode: effectiveWorkspaceMode,
    });

    const effectiveBudget = assertRoleBudget({
      ...resolved.role.budget,
      ...input.budget,
      allowedProviders:
        input.budget?.allowedProviders !== undefined
          ? [...input.budget.allowedProviders]
          : [...resolved.role.budget.allowedProviders],
      maxTokens: input.budget?.maxTokens ?? resolved.role.budget.maxTokens,
      onLimit: input.budget?.onLimit ?? resolved.role.budget.onLimit,
    });
    assertBudgetProvidersWithinPolicy(effectiveBudget, policy);

    const effectiveMeteredOptIn = resolveEffectiveMeteredOptIn(
      projectOverride,
      swarmOverride,
      {
        model: input.model,
        meteredOptIn: input.meteredOptIn,
      },
    );

    return this.#store.hireMember({
      ...input,
      roleSpec: resolved.role,
      workspaceMode: effectiveWorkspaceMode,
      budget: effectiveBudget,
      meteredOptIn: effectiveMeteredOptIn,
    });
  }
}
