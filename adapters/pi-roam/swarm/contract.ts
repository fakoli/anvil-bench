/**
 * Canonical types, constants, Chord Kind identifiers, and strict runtime
 * validators matching `contracts/swarm-board.v1.json`.
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

export const SWARM_SCHEMA_ID =
  "https://bench.example.test/schemas/swarm-board.v1.json";

export const CHORD_KIND_ROLE = "anvil.swarm.role";
export const CHORD_KIND_BOARD = "anvil.swarm.board";
export const CHORD_KIND_POLICY = "anvil.swarm.policy";

export const SWARM_CHORD_KINDS = Object.freeze({
  role: CHORD_KIND_ROLE,
  board: CHORD_KIND_BOARD,
  policy: CHORD_KIND_POLICY,
} as const);

export type SwarmChordKind =
  (typeof SWARM_CHORD_KINDS)[keyof typeof SWARM_CHORD_KINDS];

export const ROLE_SOURCE_ANVIL_STATE = "anvil.state";
export const ROLE_SOURCE_LOCAL = "local";

export const WORKSPACE_MODES = Object.freeze([
  "inherit",
  "branch",
  "share",
] as const);
export type WorkspaceMode = (typeof WORKSPACE_MODES)[number];

export const BUDGET_LIMIT_ACTIONS = Object.freeze([
  "pause",
  "fallback-local",
] as const);
export type BudgetLimitAction = (typeof BUDGET_LIMIT_ACTIONS)[number];

export const MEMORY_SCOPES = Object.freeze(["swarm", "project"] as const);
export type MemoryScope = (typeof MEMORY_SCOPES)[number];

export const SWARM_STATUSES = Object.freeze([
  "active",
  "paused",
  "completed",
] as const);
export type SwarmStatus = (typeof SWARM_STATUSES)[number];

export const BOARD_POST_KINDS = Object.freeze([
  "message",
  "brief",
  "decision",
  "review",
  "budget",
  "system",
] as const);
export type BoardPostKind = (typeof BOARD_POST_KINDS)[number];

export const CONTRACT_LIMITS = Object.freeze({
  providerMinLen: 1,
  providerMaxLen: 64,
  roleIdMinLen: 1,
  roleIdMaxLen: 48,
  roleTitleMinLen: 1,
  roleTitleMaxLen: 120,
  roleSourceMinLen: 1,
  roleSourceMaxLen: 80,
  instructionsMaxLen: 64000,
  toolMinLen: 1,
  toolMaxLen: 120,
  modelMinLen: 1,
  modelMaxLen: 160,
  wakeOnMinLen: 1,
  wakeOnMaxLen: 64,
  maxWorkersMin: 1,
  maxWorkersMax: 64,
  defaultMaxTokensDefault: 200000,
  monitorIntervalMinSeconds: 30,
  monitorIntervalDefaultSeconds: 300,
  memberNameMinLen: 1,
  memberNameMaxLen: 32,
  conversationMinLen: 1,
  conversationMaxLen: 128,
  worktreePathMinLen: 1,
  worktreePathMaxLen: 512,
  postSeqMin: 1,
  postFromMinLen: 1,
  postFromMaxLen: 64,
  postBodyMinLen: 1,
  postBodyMaxLen: 64000,
  mentionMinLen: 1,
  mentionMaxLen: 32,
  requestIdMinLen: 1,
  requestIdMaxLen: 128,
  stateIdMinLen: 1,
  stateIdMaxLen: 64,
  stateRevisionMin: 1,
  boardGoalMaxLen: 4000,
} as const);

export const DEFAULT_CONTEXT = 131072;
export const CHAT_LIMITS = Object.freeze({
  contextTokens: [1024, 1048576],
  memoryMessages: [0, 200],
  cooldownSeconds: [0, 3600],
  lifetimeMinutes: [0, 525600],
} as const);

export const thinkingLevels = ["auto", "low", "medium", "high", "xhigh"] as const;
export type Thinking = typeof thinkingLevels[number];
export function validThinking(value: unknown): value is Thinking {
  return thinkingLevels.some(level => level === value);
}
export function reasoningEffort(thinking?: Thinking) {
  return thinking && thinking !== "auto" ? { reasoning_effort: thinking } : {};
}

export function validInstructions(value: unknown): value is string {
  return typeof value === "string" && !value.includes("\0") && new TextEncoder().encode(value).length <= 2048;
}
export function validTrigger(value: unknown): value is string {
  return typeof value === "string" && /^[\p{L}\p{N} .,+&()_-]{0,80}$/u.test(value);
}

export const participationLevels = ["direct", "reserved", "balanced", "proactive", "collaborative"] as const;
export type Participation = typeof participationLevels[number];
export function validParticipation(value: unknown): value is Participation {
  return participationLevels.some(level => level === value);
}
export function validResponseLength(value: unknown): value is "brief" | "standard" | "detailed" {
  return value === "brief" || value === "standard" || value === "detailed";
}

export interface RoleBudget {
  participation?: Participation;
  guestParticipationLimit?: Participation;
  responseLength?: "brief" | "standard" | "detailed";
  askFollowUps?: boolean;
  instructions?: string;
  trigger?: string;
  thinking?: Thinking;
  workTools?: string[];
  contextTokens?: number;
  memoryMessages?: number;
  cooldownSeconds?: number;
  lifetimeMinutes?: number;
  allowedProviders: string[];
  maxTokens: number;
  onLimit: BudgetLimitAction;
}

export interface RoleSpec {
  roleId: string;
  title: string;
  source: string;
  instructions: string;
  tools: string[];
  workspaceMode: WorkspaceMode;
  model: string | null;
  budget: RoleBudget;
  wakeOn: string[];
  memoryScope: MemoryScope;
}

export interface PolicyConfig {
  defaultModel: string;
  allowedProviders: string[];
  meteredProviders: string[];
  requireOptInForMetered: boolean;
  maxWorkers: number;
  defaultOnLimit: BudgetLimitAction;
  defaultMaxTokens?: number;
  ownerTokenBudgetsEnabled?: boolean;
  monitorIntervalSeconds?: number;
  autoCreateBoardOnPrdInit?: boolean;
}

export interface ResolvedPolicyConfig extends PolicyConfig {
  defaultMaxTokens: number;
  ownerTokenBudgetsEnabled: boolean;
  monitorIntervalSeconds: number;
  autoCreateBoardOnPrdInit: boolean;
}

export interface SwarmMember {
  /** Absent on legacy workers and the shared coordinator, which belong to the bench. */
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

export interface AnvilStateLink {
  projectId: string;
  prdId: string;
  revision: number;
  openDecisions: number;
  readyTasks: number;
  activeClaims: number;
  lastEventSeq: number;
}

export interface SwarmBoard {
  goal: string;
  status: SwarmStatus;
  members: SwarmMember[];
  posts: BoardPost[];
  stateLink?: AnvilStateLink;
}

export interface ValidationIssue {
  path: string;
  message: string;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: ValidationIssue[] };

export class ContractValidationError extends Error {
  readonly schemaDef: string;
  readonly issues: readonly ValidationIssue[];

  constructor(schemaDef: string, issues: readonly ValidationIssue[]) {
    const summary = issues
      .map((issue) => `${issue.path}: ${issue.message}`)
      .join("; ");
    super(`Invalid ${schemaDef}: ${summary}`);
    this.name = "ContractValidationError";
    this.schemaDef = schemaDef;
    this.issues = Object.freeze(issues.map((i) => ({ ...i })));
  }
}

export interface ChordKindDescriptor<T> {
  readonly kind: SwarmChordKind;
  readonly schemaId: string;
  readonly defName: string;
  readonly validate: (value: unknown) => ValidationResult<T>;
  readonly assert: (value: unknown) => T;
}

export function codePointLength(value: string): number {
  let count = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      }
    }
    count += 1;
  }
  return count;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isOneOf<T extends string>(
  value: unknown,
  allowed: readonly T[],
): value is T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value);
}

function checkPlainObjectKeys(
  value: unknown,
  path: string,
  requiredKeys: readonly string[],
  allowedKeys: ReadonlySet<string>,
  issues: ValidationIssue[],
): value is Record<string, unknown> {
  if (!isPlainObject(value)) {
    issues.push({ path, message: "must be a JSON object" });
    return false;
  }

  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      issues.push({
        path: `${path}.${key}`,
        message: "unknown property is not allowed (additionalProperties: false)",
      });
    }
  }

  for (const key of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(value, key) || value[key] === undefined) {
      issues.push({
        path: `${path}.${key}`,
        message: "is required",
      });
    }
  }

  return true;
}

function checkString(
  value: unknown,
  path: string,
  minLength: number,
  maxLength: number,
  issues: ValidationIssue[],
): void {
  if (typeof value !== "string") {
    issues.push({ path, message: "must be a string" });
    return;
  }
  const len = codePointLength(value);
  if (len < minLength) {
    issues.push({
      path,
      message: `length ${len} is less than minimum ${minLength}`,
    });
  }
  if (len > maxLength) {
    issues.push({
      path,
      message: `length ${len} exceeds maximum ${maxLength}`,
    });
  }
}

function checkNullableString(
  value: unknown,
  path: string,
  minLength: number,
  maxLength: number,
  issues: ValidationIssue[],
): void {
  if (value === null) {
    return;
  }
  if (typeof value !== "string") {
    issues.push({ path, message: "must be a string or null" });
    return;
  }
  checkString(value, path, minLength, maxLength, issues);
}

function checkStringArray(
  value: unknown,
  path: string,
  minLength: number,
  maxLength: number,
  issues: ValidationIssue[],
): void {
  if (!Array.isArray(value)) {
    issues.push({ path, message: "must be an array of strings" });
    return;
  }
  for (let i = 0; i < value.length; i += 1) {
    checkString(value[i], `${path}[${i}]`, minLength, maxLength, issues);
  }
}

function checkInteger(
  value: unknown,
  path: string,
  minimum: number,
  maximum: number | undefined,
  issues: ValidationIssue[],
): void {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    issues.push({ path, message: "must be a safe integer" });
    return;
  }
  if (value < minimum) {
    issues.push({ path, message: `value ${value} is less than minimum ${minimum}` });
  }
  if (maximum !== undefined && value > maximum) {
    issues.push({ path, message: `value ${value} exceeds maximum ${maximum}` });
  }
}

function checkBoolean(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (typeof value !== "boolean") {
    issues.push({ path, message: "must be a boolean" });
  }
}

function checkEnum<T extends string>(
  value: unknown,
  path: string,
  allowed: readonly T[],
  issues: ValidationIssue[],
): void {
  if (!isOneOf(value, allowed)) {
    issues.push({
      path,
      message: `must be one of: ${allowed.join(", ")}`,
    });
  }
}

const ROLE_BUDGET_REQUIRED = [
  "allowedProviders",
  "maxTokens",
  "onLimit",
] as const;
const ROLE_BUDGET_ALLOWED = new Set<string>([...ROLE_BUDGET_REQUIRED, "instructions", "trigger", "thinking", "participation", "guestParticipationLimit", "responseLength", "askFollowUps", "workTools", ...Object.keys(CHAT_LIMITS)]);

export function validWorkTools(ids: unknown): ids is string[] {
  return Array.isArray(ids) && ids.length <= 16 && new Set(ids).size === ids.length &&
    ids.every(id => typeof id === "string" && /^(plugin|skill|mcp):[a-z0-9][a-z0-9._-]{0,62}$/.test(id));
}

function collectRoleBudgetIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (!checkPlainObjectKeys(value, path, ROLE_BUDGET_REQUIRED, ROLE_BUDGET_ALLOWED, issues)) {
    return;
  }
  if (value.allowedProviders !== undefined) {
    checkStringArray(value.allowedProviders, `${path}.allowedProviders`, CONTRACT_LIMITS.providerMinLen, CONTRACT_LIMITS.providerMaxLen, issues);
  }
  if (value.instructions !== undefined && !validInstructions(value.instructions))
    issues.push({ path: path + ".instructions", message: "expected at most 2048 UTF-8 bytes" });
  if (value.trigger !== undefined && !validTrigger(value.trigger))
    issues.push({ path: path + ".trigger", message: "invalid trigger description" });
  if (value.thinking !== undefined && !validThinking(value.thinking))
    issues.push({ path: path + ".thinking", message: "invalid thinking level" });
  for (const key of ["participation", "guestParticipationLimit"]) {
    if (value[key] !== undefined && !validParticipation(value[key]))
      issues.push({ path: path + "." + key, message: "invalid participation level" });
  }
  if (value.responseLength !== undefined && !validResponseLength(value.responseLength))
    issues.push({ path: path + ".responseLength", message: "invalid response length" });
  if (value.askFollowUps !== undefined && typeof value.askFollowUps !== "boolean")
    issues.push({ path: path + ".askFollowUps", message: "expected a boolean" });
  if (value.workTools !== undefined && !validWorkTools(value.workTools))
    issues.push({ path: `${path}.workTools`, message: "expected up to 16 distinct work tool IDs" });
  for (const [key, [min, max]] of Object.entries(CHAT_LIMITS)) {
    if (value[key] !== undefined) checkInteger(value[key], `${path}.${key}`, min, max, issues);
  }
  if (value.maxTokens !== undefined) {
    checkInteger(value.maxTokens, `${path}.maxTokens`, 0, undefined, issues);
  }
  if (value.onLimit !== undefined) {
    checkEnum(value.onLimit, `${path}.onLimit`, BUDGET_LIMIT_ACTIONS, issues);
  }
}

const ROLE_SPEC_REQUIRED = [
  "roleId",
  "title",
  "source",
  "instructions",
  "tools",
  "workspaceMode",
  "model",
  "budget",
  "wakeOn",
  "memoryScope",
] as const;
const ROLE_SPEC_ALLOWED = new Set<string>(ROLE_SPEC_REQUIRED);

function collectRoleSpecIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (!checkPlainObjectKeys(value, path, ROLE_SPEC_REQUIRED, ROLE_SPEC_ALLOWED, issues)) {
    return;
  }
  if (value.roleId !== undefined) {
    checkString(
      value.roleId,
      `${path}.roleId`,
      CONTRACT_LIMITS.roleIdMinLen,
      CONTRACT_LIMITS.roleIdMaxLen,
      issues,
    );
  }
  if (value.title !== undefined) {
    checkString(
      value.title,
      `${path}.title`,
      CONTRACT_LIMITS.roleTitleMinLen,
      CONTRACT_LIMITS.roleTitleMaxLen,
      issues,
    );
  }
  if (value.source !== undefined) {
    checkString(
      value.source,
      `${path}.source`,
      CONTRACT_LIMITS.roleSourceMinLen,
      CONTRACT_LIMITS.roleSourceMaxLen,
      issues,
    );
  }
  if (value.instructions !== undefined) {
    checkString(
      value.instructions,
      `${path}.instructions`,
      0,
      CONTRACT_LIMITS.instructionsMaxLen,
      issues,
    );
  }
  if (value.tools !== undefined) {
    checkStringArray(
      value.tools,
      `${path}.tools`,
      CONTRACT_LIMITS.toolMinLen,
      CONTRACT_LIMITS.toolMaxLen,
      issues,
    );
  }
  if (value.workspaceMode !== undefined) {
    checkEnum(value.workspaceMode, `${path}.workspaceMode`, WORKSPACE_MODES, issues);
  }
  if (value.model !== undefined) {
    checkNullableString(
      value.model,
      `${path}.model`,
      CONTRACT_LIMITS.modelMinLen,
      CONTRACT_LIMITS.modelMaxLen,
      issues,
    );
  }
  if (value.budget !== undefined) {
    collectRoleBudgetIssues(value.budget, `${path}.budget`, issues);
  }
  if (value.wakeOn !== undefined) {
    checkStringArray(
      value.wakeOn,
      `${path}.wakeOn`,
      CONTRACT_LIMITS.wakeOnMinLen,
      CONTRACT_LIMITS.wakeOnMaxLen,
      issues,
    );
  }
  if (value.memoryScope !== undefined) {
    checkEnum(value.memoryScope, `${path}.memoryScope`, MEMORY_SCOPES, issues);
  }
}

const POLICY_CONFIG_REQUIRED = [
  "defaultModel",
  "allowedProviders",
  "meteredProviders",
  "requireOptInForMetered",
  "maxWorkers",
  "defaultOnLimit",
] as const;
const POLICY_CONFIG_ALLOWED = new Set<string>([
  ...POLICY_CONFIG_REQUIRED,
  "defaultMaxTokens",
  "ownerTokenBudgetsEnabled",
  "monitorIntervalSeconds",
  "autoCreateBoardOnPrdInit",
]);

function collectPolicyConfigIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (!checkPlainObjectKeys(value, path, POLICY_CONFIG_REQUIRED, POLICY_CONFIG_ALLOWED, issues)) {
    return;
  }
  if (value.defaultModel !== undefined) {
    checkString(
      value.defaultModel,
      `${path}.defaultModel`,
      CONTRACT_LIMITS.modelMinLen,
      CONTRACT_LIMITS.modelMaxLen,
      issues,
    );
  }
  if (value.allowedProviders !== undefined) {
    checkStringArray(
      value.allowedProviders,
      `${path}.allowedProviders`,
      CONTRACT_LIMITS.providerMinLen,
      CONTRACT_LIMITS.providerMaxLen,
      issues,
    );
  }
  if (value.meteredProviders !== undefined) {
    checkStringArray(
      value.meteredProviders,
      `${path}.meteredProviders`,
      CONTRACT_LIMITS.providerMinLen,
      CONTRACT_LIMITS.providerMaxLen,
      issues,
    );
  }
  if (value.requireOptInForMetered !== undefined) {
    checkBoolean(value.requireOptInForMetered, `${path}.requireOptInForMetered`, issues);
  }
  if (value.maxWorkers !== undefined) {
    checkInteger(
      value.maxWorkers,
      `${path}.maxWorkers`,
      CONTRACT_LIMITS.maxWorkersMin,
      CONTRACT_LIMITS.maxWorkersMax,
      issues,
    );
  }
  if (value.defaultOnLimit !== undefined) {
    checkEnum(value.defaultOnLimit, `${path}.defaultOnLimit`, BUDGET_LIMIT_ACTIONS, issues);
  }
  if (value.ownerTokenBudgetsEnabled !== undefined) {
    checkBoolean(value.ownerTokenBudgetsEnabled, `${path}.ownerTokenBudgetsEnabled`, issues);
  }
  if (value.defaultMaxTokens !== undefined) {
    checkInteger(value.defaultMaxTokens, `${path}.defaultMaxTokens`, 0, undefined, issues);
  }
  if (value.monitorIntervalSeconds !== undefined) {
    checkInteger(
      value.monitorIntervalSeconds,
      `${path}.monitorIntervalSeconds`,
      CONTRACT_LIMITS.monitorIntervalMinSeconds,
      undefined,
      issues,
    );
  }
  if (value.autoCreateBoardOnPrdInit !== undefined) {
    checkBoolean(value.autoCreateBoardOnPrdInit, `${path}.autoCreateBoardOnPrdInit`, issues);
  }
}

const SWARM_MEMBER_REQUIRED = [
  "name",
  "roleId",
  "roleTitle",
  "roleSource",
  "conversation",
  "workspaceMode",
  "worktreePath",
  "model",
  "budget",
  "tokensUsed",
  "paused",
  "fallbackActive",
  "archived",
  "joinedAt",
] as const;
const SWARM_MEMBER_ALLOWED = new Set<string>([...SWARM_MEMBER_REQUIRED, "owner"]);

function collectSwarmMemberIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (!checkPlainObjectKeys(value, path, SWARM_MEMBER_REQUIRED, SWARM_MEMBER_ALLOWED, issues)) {
    return;
  }
  if (value.owner !== undefined && checkPlainObjectKeys(
    value.owner, `${path}.owner`, ["id", "username"], new Set(["id", "username"]), issues,
  )) {
    checkString(value.owner.id, `${path}.owner.id`, 1, 64, issues);
    checkString(value.owner.username, `${path}.owner.username`, 1, 64, issues);
  }
  if (value.name !== undefined) {
    checkString(
      value.name,
      `${path}.name`,
      CONTRACT_LIMITS.memberNameMinLen,
      CONTRACT_LIMITS.memberNameMaxLen,
      issues,
    );
  }
  if (value.roleId !== undefined) {
    checkString(
      value.roleId,
      `${path}.roleId`,
      CONTRACT_LIMITS.roleIdMinLen,
      CONTRACT_LIMITS.roleIdMaxLen,
      issues,
    );
  }
  if (value.roleTitle !== undefined) {
    checkString(
      value.roleTitle,
      `${path}.roleTitle`,
      CONTRACT_LIMITS.roleTitleMinLen,
      CONTRACT_LIMITS.roleTitleMaxLen,
      issues,
    );
  }
  if (value.roleSource !== undefined) {
    checkString(
      value.roleSource,
      `${path}.roleSource`,
      CONTRACT_LIMITS.roleSourceMinLen,
      CONTRACT_LIMITS.roleSourceMaxLen,
      issues,
    );
  }
  if (value.conversation !== undefined) {
    checkNullableString(
      value.conversation,
      `${path}.conversation`,
      CONTRACT_LIMITS.conversationMinLen,
      CONTRACT_LIMITS.conversationMaxLen,
      issues,
    );
  }
  if (value.workspaceMode !== undefined) {
    checkEnum(value.workspaceMode, `${path}.workspaceMode`, WORKSPACE_MODES, issues);
  }
  if (value.worktreePath !== undefined) {
    checkNullableString(
      value.worktreePath,
      `${path}.worktreePath`,
      CONTRACT_LIMITS.worktreePathMinLen,
      CONTRACT_LIMITS.worktreePathMaxLen,
      issues,
    );
  }
  if (value.model !== undefined) {
    checkNullableString(
      value.model,
      `${path}.model`,
      CONTRACT_LIMITS.modelMinLen,
      CONTRACT_LIMITS.modelMaxLen,
      issues,
    );
  }
  if (value.budget !== undefined) {
    collectRoleBudgetIssues(value.budget, `${path}.budget`, issues);
  }
  if (value.tokensUsed !== undefined) {
    checkInteger(value.tokensUsed, `${path}.tokensUsed`, 0, undefined, issues);
  }
  if (value.paused !== undefined) {
    checkBoolean(value.paused, `${path}.paused`, issues);
  }
  if (value.fallbackActive !== undefined) {
    checkBoolean(value.fallbackActive, `${path}.fallbackActive`, issues);
  }
  if (value.archived !== undefined) {
    checkBoolean(value.archived, `${path}.archived`, issues);
  }
  if (value.joinedAt !== undefined) {
    checkInteger(value.joinedAt, `${path}.joinedAt`, 0, undefined, issues);
  }
}

const BOARD_POST_REQUIRED = [
  "seq",
  "at",
  "from",
  "kind",
  "body",
  "mentions",
  "requestId",
] as const;
const BOARD_POST_ALLOWED = new Set<string>(BOARD_POST_REQUIRED);

function collectBoardPostIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (!checkPlainObjectKeys(value, path, BOARD_POST_REQUIRED, BOARD_POST_ALLOWED, issues)) {
    return;
  }
  if (value.seq !== undefined) {
    checkInteger(value.seq, `${path}.seq`, CONTRACT_LIMITS.postSeqMin, undefined, issues);
  }
  if (value.at !== undefined) {
    checkInteger(value.at, `${path}.at`, 0, undefined, issues);
  }
  if (value.from !== undefined) {
    checkString(
      value.from,
      `${path}.from`,
      CONTRACT_LIMITS.postFromMinLen,
      CONTRACT_LIMITS.postFromMaxLen,
      issues,
    );
  }
  if (value.kind !== undefined) {
    checkEnum(value.kind, `${path}.kind`, BOARD_POST_KINDS, issues);
  }
  if (value.body !== undefined) {
    checkString(
      value.body,
      `${path}.body`,
      CONTRACT_LIMITS.postBodyMinLen,
      CONTRACT_LIMITS.postBodyMaxLen,
      issues,
    );
  }
  if (value.mentions !== undefined) {
    checkStringArray(
      value.mentions,
      `${path}.mentions`,
      CONTRACT_LIMITS.mentionMinLen,
      CONTRACT_LIMITS.mentionMaxLen,
      issues,
    );
  }
  if (value.requestId !== undefined) {
    checkNullableString(
      value.requestId,
      `${path}.requestId`,
      CONTRACT_LIMITS.requestIdMinLen,
      CONTRACT_LIMITS.requestIdMaxLen,
      issues,
    );
  }
}

const ANVIL_STATE_LINK_REQUIRED = [
  "projectId",
  "prdId",
  "revision",
  "openDecisions",
  "readyTasks",
  "activeClaims",
  "lastEventSeq",
] as const;
const ANVIL_STATE_LINK_ALLOWED = new Set<string>(ANVIL_STATE_LINK_REQUIRED);

function collectAnvilStateLinkIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (
    !checkPlainObjectKeys(
      value,
      path,
      ANVIL_STATE_LINK_REQUIRED,
      ANVIL_STATE_LINK_ALLOWED,
      issues,
    )
  ) {
    return;
  }
  if (value.projectId !== undefined) {
    checkString(
      value.projectId,
      `${path}.projectId`,
      CONTRACT_LIMITS.stateIdMinLen,
      CONTRACT_LIMITS.stateIdMaxLen,
      issues,
    );
  }
  if (value.prdId !== undefined) {
    checkString(
      value.prdId,
      `${path}.prdId`,
      CONTRACT_LIMITS.stateIdMinLen,
      CONTRACT_LIMITS.stateIdMaxLen,
      issues,
    );
  }
  if (value.revision !== undefined) {
    checkInteger(
      value.revision,
      `${path}.revision`,
      CONTRACT_LIMITS.stateRevisionMin,
      undefined,
      issues,
    );
  }
  if (value.openDecisions !== undefined) {
    checkInteger(value.openDecisions, `${path}.openDecisions`, 0, undefined, issues);
  }
  if (value.readyTasks !== undefined) {
    checkInteger(value.readyTasks, `${path}.readyTasks`, 0, undefined, issues);
  }
  if (value.activeClaims !== undefined) {
    checkInteger(value.activeClaims, `${path}.activeClaims`, 0, undefined, issues);
  }
  if (value.lastEventSeq !== undefined) {
    checkInteger(value.lastEventSeq, `${path}.lastEventSeq`, 0, undefined, issues);
  }
}

const SWARM_BOARD_REQUIRED = ["goal", "status", "members", "posts"] as const;
const SWARM_BOARD_ALLOWED = new Set<string>([
  ...SWARM_BOARD_REQUIRED,
  "stateLink",
]);

function collectSwarmBoardIssues(
  value: unknown,
  path: string,
  issues: ValidationIssue[],
): void {
  if (!checkPlainObjectKeys(value, path, SWARM_BOARD_REQUIRED, SWARM_BOARD_ALLOWED, issues)) {
    return;
  }
  if (value.goal !== undefined) {
    checkString(value.goal, `${path}.goal`, 0, CONTRACT_LIMITS.boardGoalMaxLen, issues);
  }
  if (value.status !== undefined) {
    checkEnum(value.status, `${path}.status`, SWARM_STATUSES, issues);
  }
  if (value.members !== undefined) {
    if (!Array.isArray(value.members)) {
      issues.push({ path: `${path}.members`, message: "must be an array" });
    } else {
      for (let i = 0; i < value.members.length; i += 1) {
        collectSwarmMemberIssues(value.members[i], `${path}.members[${i}]`, issues);
      }
    }
  }
  if (value.posts !== undefined) {
    if (!Array.isArray(value.posts)) {
      issues.push({ path: `${path}.posts`, message: "must be an array" });
    } else {
      for (let i = 0; i < value.posts.length; i += 1) {
        collectBoardPostIssues(value.posts[i], `${path}.posts[${i}]`, issues);
      }
    }
  }
  if (value.stateLink !== undefined) {
    collectAnvilStateLinkIssues(value.stateLink, `${path}.stateLink`, issues);
  }
}

function finalizeValidation<T>(
  value: unknown,
  issues: ValidationIssue[],
): ValidationResult<T> {
  if (issues.length > 0) {
    return { ok: false, errors: issues };
  }
  return { ok: true, value: value as T };
}

export function validateRoleBudget(value: unknown): ValidationResult<RoleBudget> {
  const issues: ValidationIssue[] = [];
  collectRoleBudgetIssues(value, "RoleBudget", issues);
  return finalizeValidation<RoleBudget>(value, issues);
}

export function assertRoleBudget(value: unknown): RoleBudget {
  const result = validateRoleBudget(value);
  if (!result.ok) {
    throw new ContractValidationError("RoleBudget", result.errors);
  }
  return result.value;
}

export function validateRoleSpec(value: unknown): ValidationResult<RoleSpec> {
  const issues: ValidationIssue[] = [];
  collectRoleSpecIssues(value, "RoleSpec", issues);
  return finalizeValidation<RoleSpec>(value, issues);
}

export function assertRoleSpec(value: unknown): RoleSpec {
  const result = validateRoleSpec(value);
  if (!result.ok) {
    throw new ContractValidationError("RoleSpec", result.errors);
  }
  return result.value;
}

export function validatePolicyConfig(value: unknown): ValidationResult<PolicyConfig> {
  const issues: ValidationIssue[] = [];
  collectPolicyConfigIssues(value, "PolicyConfig", issues);
  return finalizeValidation<PolicyConfig>(value, issues);
}

export function assertPolicyConfig(value: unknown): PolicyConfig {
  const result = validatePolicyConfig(value);
  if (!result.ok) {
    throw new ContractValidationError("PolicyConfig", result.errors);
  }
  return result.value;
}

export function validateSwarmMember(value: unknown): ValidationResult<SwarmMember> {
  const issues: ValidationIssue[] = [];
  collectSwarmMemberIssues(value, "SwarmMember", issues);
  return finalizeValidation<SwarmMember>(value, issues);
}

export function assertSwarmMember(value: unknown): SwarmMember {
  const result = validateSwarmMember(value);
  if (!result.ok) {
    throw new ContractValidationError("SwarmMember", result.errors);
  }
  return result.value;
}

export function validateBoardPost(value: unknown): ValidationResult<BoardPost> {
  const issues: ValidationIssue[] = [];
  collectBoardPostIssues(value, "BoardPost", issues);
  return finalizeValidation<BoardPost>(value, issues);
}

export function assertBoardPost(value: unknown): BoardPost {
  const result = validateBoardPost(value);
  if (!result.ok) {
    throw new ContractValidationError("BoardPost", result.errors);
  }
  return result.value;
}

export function validateAnvilStateLink(
  value: unknown,
): ValidationResult<AnvilStateLink> {
  const issues: ValidationIssue[] = [];
  collectAnvilStateLinkIssues(value, "AnvilStateLink", issues);
  return finalizeValidation<AnvilStateLink>(value, issues);
}

export function assertAnvilStateLink(value: unknown): AnvilStateLink {
  const result = validateAnvilStateLink(value);
  if (!result.ok) {
    throw new ContractValidationError("AnvilStateLink", result.errors);
  }
  return result.value;
}

export function validateSwarmBoard(value: unknown): ValidationResult<SwarmBoard> {
  const issues: ValidationIssue[] = [];
  collectSwarmBoardIssues(value, "SwarmBoard", issues);
  return finalizeValidation<SwarmBoard>(value, issues);
}

export function assertSwarmBoard(value: unknown): SwarmBoard {
  const result = validateSwarmBoard(value);
  if (!result.ok) {
    throw new ContractValidationError("SwarmBoard", result.errors);
  }
  return result.value;
}

export const ROLE_CHORD_KIND: ChordKindDescriptor<RoleSpec> = Object.freeze({
  kind: CHORD_KIND_ROLE,
  schemaId: SWARM_SCHEMA_ID,
  defName: "RoleSpec",
  validate: validateRoleSpec,
  assert: assertRoleSpec,
});

export const BOARD_CHORD_KIND: ChordKindDescriptor<SwarmBoard> = Object.freeze({
  kind: CHORD_KIND_BOARD,
  schemaId: SWARM_SCHEMA_ID,
  defName: "SwarmBoard",
  validate: validateSwarmBoard,
  assert: assertSwarmBoard,
});

export const POLICY_CHORD_KIND: ChordKindDescriptor<PolicyConfig> = Object.freeze({
  kind: CHORD_KIND_POLICY,
  schemaId: SWARM_SCHEMA_ID,
  defName: "PolicyConfig",
  validate: validatePolicyConfig,
  assert: assertPolicyConfig,
});

export const CHORD_KIND_DESCRIPTORS = Object.freeze({
  [CHORD_KIND_ROLE]: ROLE_CHORD_KIND,
  [CHORD_KIND_BOARD]: BOARD_CHORD_KIND,
  [CHORD_KIND_POLICY]: POLICY_CHORD_KIND,
} as const);
