/**
 * Default `anvil.swarm.policy` configuration and fail-closed provider /
 * metered-model opt-in enforcement.
 */

import {
  CONTRACT_LIMITS,
  assertPolicyConfig,
  assertRoleBudget,
} from "./contract.ts";
import type {
  PolicyConfig,
  ResolvedPolicyConfig,
  RoleBudget,
  SwarmMember,
} from "./contract.ts";

export type PolicyErrorCode =
  | "INVALID_MODEL"
  | "INVALID_DEFAULT_MODEL"
  | "PROVIDER_NOT_ALLOWED"
  | "ROLE_PROVIDER_NOT_ALLOWED"
  | "METERED_PROVIDER_OPT_IN_REQUIRED"
  | "MAX_WORKERS_EXCEEDED";

export class PolicyViolationError extends Error {
  readonly code: PolicyErrorCode;

  constructor(code: PolicyErrorCode, message: string) {
    super(message);
    this.name = "PolicyViolationError";
    this.code = code;
  }
}

export const DEFAULT_POLICY_CONFIG: Readonly<ResolvedPolicyConfig> = Object.freeze({
  defaultModel: "anvil/llm.primary",
  allowedProviders: Object.freeze(["anvil"]) as unknown as string[],
  meteredProviders: Object.freeze([]) as unknown as string[],
  requireOptInForMetered: true,
  maxWorkers: 4,
  defaultOnLimit: "pause",
  defaultMaxTokens: CONTRACT_LIMITS.defaultMaxTokensDefault,
  ownerTokenBudgetsEnabled: true,
  monitorIntervalSeconds: CONTRACT_LIMITS.monitorIntervalDefaultSeconds,
  autoCreateBoardOnPrdInit: true,
});

export interface ModelAccessOptions {
  budget?: RoleBudget;
  meteredOptIn?: boolean;
}

export type ModelAccessDecision =
  | { allowed: true; provider: string; metered: boolean }
  | { allowed: false; code: PolicyErrorCode; provider: string | null; reason: string };

/**
 * Creates a fresh mutable copy of the PRD-mandated default `PolicyConfig`.
 */
export function createDefaultPolicyConfig(): ResolvedPolicyConfig {
  return {
    defaultModel: DEFAULT_POLICY_CONFIG.defaultModel,
    allowedProviders: [...DEFAULT_POLICY_CONFIG.allowedProviders],
    meteredProviders: [...DEFAULT_POLICY_CONFIG.meteredProviders],
    requireOptInForMetered: DEFAULT_POLICY_CONFIG.requireOptInForMetered,
    maxWorkers: DEFAULT_POLICY_CONFIG.maxWorkers,
    defaultOnLimit: DEFAULT_POLICY_CONFIG.defaultOnLimit,
    defaultMaxTokens: DEFAULT_POLICY_CONFIG.defaultMaxTokens,
    ownerTokenBudgetsEnabled: DEFAULT_POLICY_CONFIG.ownerTokenBudgetsEnabled,
    monitorIntervalSeconds: DEFAULT_POLICY_CONFIG.monitorIntervalSeconds,
    autoCreateBoardOnPrdInit: DEFAULT_POLICY_CONFIG.autoCreateBoardOnPrdInit,
  };
}

/**
 * Creates a default `RoleBudget` derived from a policy configuration.
 */
export function createDefaultRoleBudget(
  policy: PolicyConfig = DEFAULT_POLICY_CONFIG,
): RoleBudget {
  const resolved = resolvePolicyConfig(policy);
  return assertRoleBudget({
    allowedProviders: [...resolved.allowedProviders],
    maxTokens: resolved.defaultMaxTokens,
    onLimit: resolved.defaultOnLimit,
  });
}

/**
 * Validates `policy` against `contracts/swarm-board.v1.json` and fills optional
 * schema defaults (`defaultMaxTokens`, `monitorIntervalSeconds`,
 * `autoCreateBoardOnPrdInit`).
 */
export function resolvePolicyConfig(policy: PolicyConfig): ResolvedPolicyConfig {
  assertPolicyConfig(policy);
  return {
    defaultModel: policy.defaultModel,
    allowedProviders: [...policy.allowedProviders],
    meteredProviders: [...policy.meteredProviders],
    requireOptInForMetered: policy.requireOptInForMetered,
    maxWorkers: policy.maxWorkers,
    defaultOnLimit: policy.defaultOnLimit,
    ownerTokenBudgetsEnabled: policy.ownerTokenBudgetsEnabled ?? true,
    defaultMaxTokens:
      policy.defaultMaxTokens ?? DEFAULT_POLICY_CONFIG.defaultMaxTokens,
    monitorIntervalSeconds:
      policy.monitorIntervalSeconds ??
      DEFAULT_POLICY_CONFIG.monitorIntervalSeconds,
    autoCreateBoardOnPrdInit:
      policy.autoCreateBoardOnPrdInit ??
      DEFAULT_POLICY_CONFIG.autoCreateBoardOnPrdInit,
  };
}

/**
 * Merges a partial policy override onto a base policy and validates the result.
 */
export function mergePolicyConfig(
  base: PolicyConfig,
  override: Partial<PolicyConfig>,
): ResolvedPolicyConfig {
  const resolvedBase = resolvePolicyConfig(base);
  const merged: PolicyConfig = {
    defaultModel: override.defaultModel ?? resolvedBase.defaultModel,
    allowedProviders:
      override.allowedProviders !== undefined
        ? [...override.allowedProviders]
        : [...resolvedBase.allowedProviders],
    meteredProviders:
      override.meteredProviders !== undefined
        ? [...override.meteredProviders]
        : [...resolvedBase.meteredProviders],
    requireOptInForMetered:
      override.requireOptInForMetered ?? resolvedBase.requireOptInForMetered,
    maxWorkers: override.maxWorkers ?? resolvedBase.maxWorkers,
    defaultOnLimit: override.defaultOnLimit ?? resolvedBase.defaultOnLimit,
    ownerTokenBudgetsEnabled: override.ownerTokenBudgetsEnabled ?? resolvedBase.ownerTokenBudgetsEnabled,
    defaultMaxTokens:
      override.defaultMaxTokens ?? resolvedBase.defaultMaxTokens,
    monitorIntervalSeconds:
      override.monitorIntervalSeconds ?? resolvedBase.monitorIntervalSeconds,
    autoCreateBoardOnPrdInit:
      override.autoCreateBoardOnPrdInit ??
      resolvedBase.autoCreateBoardOnPrdInit,
  };
  return resolvePolicyConfig(merged);
}

/**
 * Extracts `<provider>` from `<provider>/<model-id>`. Returns `null` if the
 * model identifier is malformed or missing a provider prefix.
 */
export function extractModelProvider(model: string): string | null {
  if (typeof model !== "string") {
    return null;
  }
  const slashIndex = model.indexOf("/");
  if (slashIndex <= 0 || slashIndex === model.length - 1) {
    return null;
  }
  const provider = model.slice(0, slashIndex);
  const modelId = model.slice(slashIndex + 1);
  if (provider.trim() !== provider || modelId.trim() !== modelId) {
    return null;
  }
  return provider;
}

/**
 * Evaluates whether `model` is allowed under `policy` and optional `budget`
 * and `meteredOptIn`. Always fails closed on malformed models, unallowed
 * providers, or metered providers without explicit opt-in.
 */
export function evaluateModelAccess(
  model: string,
  policy: PolicyConfig,
  options: ModelAccessOptions = {},
): ModelAccessDecision {
  const provider = extractModelProvider(model);
  if (provider === null) {
    return {
      allowed: false,
      code: "INVALID_MODEL",
      provider: null,
      reason: `Model "${model}" must use "<provider>/<model-id>" format`,
    };
  }

  if (!policy.allowedProviders.includes(provider)) {
    return {
      allowed: false,
      code: "PROVIDER_NOT_ALLOWED",
      provider,
      reason: `Provider "${provider}" is not in policy.allowedProviders`,
    };
  }

  if (options.budget !== undefined) {
    if (!options.budget.allowedProviders.includes(provider)) {
      return {
        allowed: false,
        code: "ROLE_PROVIDER_NOT_ALLOWED",
        provider,
        reason: `Provider "${provider}" is not in role budget.allowedProviders`,
      };
    }
  }

  const metered = policy.meteredProviders.includes(provider);
  if (metered && policy.requireOptInForMetered && options.meteredOptIn !== true) {
    return {
      allowed: false,
      code: "METERED_PROVIDER_OPT_IN_REQUIRED",
      provider,
      reason: `Provider "${provider}" is metered and requires explicit opt-in`,
    };
  }

  return { allowed: true, provider, metered };
}

/**
 * Throws `PolicyViolationError` if `model` is not permitted under `policy`.
 */
export function assertModelAllowed(
  model: string,
  policy: PolicyConfig,
  options: ModelAccessOptions = {},
): { provider: string; metered: boolean } {
  const decision = evaluateModelAccess(model, policy, options);
  if (!decision.allowed) {
    throw new PolicyViolationError(decision.code, decision.reason);
  }
  return { provider: decision.provider, metered: decision.metered };
}

/**
 * Verifies that `policy.defaultModel` is itself valid and allowed without
 * metered opt-in, so `fallback-local` always targets a permitted local model.
 */
export function assertPolicyEnforceable(
  policy: PolicyConfig,
): ResolvedPolicyConfig {
  const resolved = resolvePolicyConfig(policy);
  const decision = evaluateModelAccess(resolved.defaultModel, resolved, {
    meteredOptIn: false,
  });
  if (!decision.allowed) {
    throw new PolicyViolationError(
      "INVALID_DEFAULT_MODEL",
      `policy.defaultModel "${resolved.defaultModel}" is not allowed by policy: ${decision.reason}`,
    );
  }
  return resolved;
}

/**
 * Returns the effective token cap for a member: `budget.maxTokens` when `> 0`,
 * falling back to `policy.defaultMaxTokens` (default `200000`) when `0`.
 */
export function effectiveMaxTokens(
  budget: RoleBudget,
  policy: PolicyConfig,
): number {
  if (budget.maxTokens > 0) {
    return budget.maxTokens;
  }
  return policy.defaultMaxTokens ?? DEFAULT_POLICY_CONFIG.defaultMaxTokens;
}

// The owner preference never travels with an imported role or changes a visitor's budget.
export function memberTokenLimit(member: SwarmMember, policy: PolicyConfig): number {
  if (policy.ownerTokenBudgetsEnabled === false && (member.owner?.id ?? "bench") === "bench" &&
      extractModelProvider(member.model ?? policy.defaultModel) === "anvil" &&
      !policy.meteredProviders.includes("anvil")) return 0;
  return effectiveMaxTokens(member.budget, policy);
}
