import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  ContractValidationError,
  ROLE_SOURCE_ANVIL_STATE,
  validateRoleSpec,
  validateSwarmBoard,
} from "./contract.ts";
import { PolicyViolationError, createDefaultPolicyConfig } from "./policy.ts";
import {
  DEFAULT_MONITOR_INTERVAL_SECONDS,
  READ_ONLY_STANDING_ROLE_IDS,
  RoleInheritanceRegistry,
  RoleOverrideError,
  STANDING_ROLE_IDS,
  buildPrdBoardId,
  createStandingRoleBlueprint,
  createStandingRoles,
  ensurePrdSwarmBoard,
  isReadOnlyStandingRoleId,
  isStandingRoleId,
  resolveRoleOverrides,
  seedStandingRoles,
} from "./roles.ts";
import { SwarmStore } from "./server.ts";
import { WorktreeManager } from "./worktree.ts";

const MUTATING_CODE_TOOLS = [
  "write",
  "edit",
  "bash",
  "shell",
  "exec",
  "apply_patch",
  "anvil-rs:apply",
  "anvil-rs:claim",
  "anvil-rs:submit",
];

describe("roles.ts — standing anvil.state role blueprints", () => {
  it("contributes all 4 standing roles with anvil.state provenance and default policy budgets", () => {
    const roles = createStandingRoles();
    assert.deepEqual(
      roles.map((r) => r.roleId),
      [...STANDING_ROLE_IDS],
    );

    for (const role of roles) {
      const check = validateRoleSpec(role);
      assert.equal(check.ok, true, `role ${role.roleId} must satisfy RoleSpec`);
      assert.equal(role.source, ROLE_SOURCE_ANVIL_STATE);
      assert.equal(role.model, "anvil/llm.primary");
      assert.deepEqual(role.budget, {
        allowedProviders: ["anvil"],
        maxTokens: 200000,
        onLimit: "pause",
      });
      assert.equal(isStandingRoleId(role.roleId), true);
    }

    const byId = new Map(roles.map((r) => [r.roleId, r]));

    assert.equal(byId.get("prd-lead")?.workspaceMode, "inherit");
    assert.equal(byId.get("implementer")?.workspaceMode, "branch");
    assert.equal(byId.get("verifier")?.workspaceMode, "inherit");
    assert.equal(byId.get("monitor")?.workspaceMode, "inherit");

    const monitor = byId.get("monitor");
    assert.ok(monitor);
    assert.equal(DEFAULT_MONITOR_INTERVAL_SECONDS, 300);
    assert.ok(monitor.wakeOn.includes("timer:300s"));
    assert.ok(monitor.wakeOn.includes("budget.limit"));
    assert.ok(monitor.wakeOn.includes("swarm.stalled"));

    // Custom policy interval and default model propagate cleanly
    const customPolicy = {
      ...createDefaultPolicyConfig(),
      defaultModel: "anvil/llm.fast",
      defaultMaxTokens: 150000,
      monitorIntervalSeconds: 120,
    };
    const customMonitor = createStandingRoleBlueprint("monitor", customPolicy);
    assert.equal(customMonitor.model, "anvil/llm.fast");
    assert.equal(customMonitor.budget.maxTokens, 150000);
    assert.ok(customMonitor.wakeOn.includes("timer:120s"));
  });

  it("enforces read-only tool allowlists for prd-lead, verifier, and monitor while granting write/test tools to implementer", () => {
    const roles = createStandingRoles();
    const byId = new Map(roles.map((r) => [r.roleId, r]));

    for (const roleId of READ_ONLY_STANDING_ROLE_IDS) {
      assert.equal(isReadOnlyStandingRoleId(roleId), true);
      const role = byId.get(roleId);
      assert.ok(role);
      for (const forbidden of MUTATING_CODE_TOOLS) {
        assert.equal(
          role.tools.includes(forbidden),
          false,
          `read-only role "${roleId}" must not include "${forbidden}"`,
        );
      }
    }

    const prdLead = byId.get("prd-lead")!;
    assert.ok(prdLead.tools.includes("anvil-rs:parse_prd"));
    assert.ok(prdLead.tools.includes("anvil-rs:show_prd"));
    assert.ok(prdLead.tools.includes("read"));

    const verifier = byId.get("verifier")!;
    assert.ok(verifier.tools.includes("read"));
    assert.ok(verifier.tools.includes("test_runner"));
    assert.ok(verifier.tools.includes("anvil-rs:get_task"));

    const monitor = byId.get("monitor")!;
    assert.deepEqual(monitor.tools, [
      "anvil-rs:status",
      "anvil-rs:list_tasks",
      "swarm:read_board",
      "swarm:post_board",
    ]);

    const implementer = byId.get("implementer")!;
    assert.equal(isReadOnlyStandingRoleId("implementer"), false);
    assert.ok(implementer.tools.includes("write"));
    assert.ok(implementer.tools.includes("edit"));
    assert.ok(implementer.tools.includes("bash"));
    assert.ok(implementer.tools.includes("anvil-rs:claim"));
    assert.ok(implementer.tools.includes("anvil-rs:submit"));
  });

  it("seeds standing roles idempotently into SwarmStore without clobbering existing entries", () => {
    const store = new SwarmStore();
    const first = seedStandingRoles(store);
    assert.equal(first.length, 4);
    assert.equal(store.listRoles({ source: ROLE_SOURCE_ANVIL_STATE }).length, 4);

    // Customize a role in store and verify default seedStandingRoles does not overwrite
    const customImpl = {
      ...store.getRole("implementer")!,
      title: "Custom Implementer",
    };
    store.putRole(customImpl);
    seedStandingRoles(store);
    assert.equal(store.getRole("implementer")?.title, "Custom Implementer");

    // Explicit overwrite restores canonical standing blueprint
    seedStandingRoles(store, { overwrite: true });
    assert.equal(store.getRole("implementer")?.title, "Implementer");
  });
});

describe("roles.ts — single-field override resolution and non-duplication", () => {
  it("merges project and swarm single-field overrides without mutating or duplicating base blueprints", () => {
    const base = createStandingRoleBlueprint("implementer");
    const baseSnapshot = structuredClone(base);

    const resolved = resolveRoleOverrides(base, {
      projectOverride: {
        model: "anvil/llm.fast",
        workspaceMode: "share",
      },
      swarmOverride: {
        budget: { maxTokens: 80000 },
      },
    });

    // Base blueprint is untouched
    assert.deepEqual(base, baseSnapshot);

    // Effective role preserves provenance, inherited instructions, and other fields
    assert.equal(resolved.baseSource, ROLE_SOURCE_ANVIL_STATE);
    assert.equal(resolved.role.source, ROLE_SOURCE_ANVIL_STATE);
    assert.equal(resolved.role.roleId, "implementer");
    assert.equal(resolved.role.instructions, base.instructions);
    assert.deepEqual(resolved.role.tools, base.tools);
    assert.equal(resolved.role.model, "anvil/llm.fast");
    assert.equal(resolved.role.workspaceMode, "share");
    assert.deepEqual(resolved.role.budget, {
      allowedProviders: ["anvil"],
      maxTokens: 80000,
      onLimit: "pause",
    });
    assert.equal(resolved.hasOverrides, true);
    assert.deepEqual(resolved.overridesByLayer, {
      project: ["model", "workspaceMode"],
      swarm: ["budget.maxTokens"],
    });
    assert.deepEqual(resolved.overriddenFields, [
      "budget.maxTokens",
      "model",
      "workspaceMode",
    ]);
  });

  it("lets swarm overrides take precedence over project overrides and keeps a single blueprint in SwarmStore", () => {
    const store = new SwarmStore();
    const registry = new RoleInheritanceRegistry(store);
    const board = registry.ensurePrdBoard({
      projectId: "proj-demo",
      prdId: "PRD-auth",
      prdPath: "prds/auth.md",
    });
    assert.ok(board.boardId);

    registry.setProjectOverride("prd-lead", {
      budget: { maxTokens: 150000 },
      tools: ["read", "grep", "anvil-rs:show_prd", "swarm:read_board", "swarm:post_board"],
    });
    registry.setSwarmOverride(board.boardId, "prd-lead", {
      budget: { maxTokens: 90000 },
    });

    // SwarmStore still contains exactly the 4 base blueprints (no duplication, no mutation)
    assert.equal(store.listRoles().length, 4);
    assert.equal(store.getRole("prd-lead")?.budget.maxTokens, 200000);
    assert.ok(store.getRole("prd-lead")?.tools.includes("anvil-rs:parse_prd"));

    const resolved = registry.resolveRole("prd-lead", board.boardId);
    assert.equal(resolved.role.source, ROLE_SOURCE_ANVIL_STATE);
    assert.equal(resolved.role.budget.maxTokens, 90000);
    assert.equal(resolved.role.budget.onLimit, "pause");
    assert.deepEqual(resolved.role.tools, [
      "read",
      "grep",
      "anvil-rs:show_prd",
      "swarm:read_board",
      "swarm:post_board",
    ]);
    assert.equal(
      resolved.role.instructions,
      store.getRole("prd-lead")?.instructions,
    );
    assert.deepEqual(resolved.overridesByLayer, {
      project: ["budget.maxTokens", "tools"],
      swarm: ["budget.maxTokens"],
    });
    assert.deepEqual(resolved.overriddenFields, ["budget.maxTokens", "tools"]);

    // Hiring through the registry applies inherited overrides and preserves roleSource
    const member = registry.hireInheritedMember({
      boardId: board.boardId,
      name: "prd-lead-1",
      roleId: "prd-lead",
    });
    assert.equal(member.roleSource, ROLE_SOURCE_ANVIL_STATE);
    assert.equal(member.budget.maxTokens, 90000);

    // Clearing swarm override falls back to project override; clearing project restores base
    assert.equal(registry.clearSwarmOverride(board.boardId, "prd-lead"), true);
    assert.equal(
      registry.resolveRole("prd-lead", board.boardId).role.budget.maxTokens,
      150000,
    );
    assert.equal(registry.clearProjectOverride("prd-lead"), true);
    const restored = registry.resolveRole("prd-lead", board.boardId);
    assert.equal(restored.hasOverrides, false);
    assert.equal(restored.role.budget.maxTokens, 200000);
  });

  it("rejects disallowed policy overrides, immutable fields, and read-only posture escalations fail closed", () => {
    const basePrdLead = createStandingRoleBlueprint("prd-lead");
    const baseVerifier = createStandingRoleBlueprint("verifier");
    const baseMonitor = createStandingRoleBlueprint("monitor");

    // Immutable fields: source / roleId
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          swarmOverride: { source: "local" } as unknown as Record<string, unknown>,
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError && err.code === "IMMUTABLE_FIELD",
    );
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          projectOverride: { roleId: "other" } as unknown as Record<string, unknown>,
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError && err.code === "IMMUTABLE_FIELD",
    );

    // Unknown override field
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          swarmOverride: { extraField: true } as unknown as Record<string, unknown>,
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError && err.code === "UNKNOWN_OVERRIDE_FIELD",
    );

    // Disallowed provider in model or budget.allowedProviders
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          swarmOverride: { model: "openrouter/model-a" },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "PROVIDER_NOT_ALLOWED",
    );
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          swarmOverride: { budget: { allowedProviders: ["anvil", "openrouter"] } },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "PROVIDER_NOT_ALLOWED",
    );

    // Metered provider requires explicit opt-in even when allowed by policy
    const meteredPolicy = {
      ...createDefaultPolicyConfig(),
      allowedProviders: ["anvil", "openrouter"],
      meteredProviders: ["openrouter"],
      requireOptInForMetered: true,
    };
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          policy: meteredPolicy,
          swarmOverride: {
            model: "openrouter/model-a",
            budget: { allowedProviders: ["anvil", "openrouter"] },
          },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "METERED_PROVIDER_OPT_IN_REQUIRED",
    );
    const optedIn = resolveRoleOverrides(basePrdLead, {
      policy: meteredPolicy,
      swarmOverride: {
        model: "openrouter/model-a",
        budget: { allowedProviders: ["anvil", "openrouter"] },
        meteredOptIn: true,
      },
    });
    assert.equal(optedIn.role.model, "openrouter/model-a");

    // Read-only tool escalation rejected on prd-lead, verifier, monitor
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          swarmOverride: { tools: ["read", "write"] },
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError &&
        err.code === "READ_ONLY_TOOL_ESCALATION",
    );
    assert.throws(
      () =>
        resolveRoleOverrides(baseVerifier, {
          projectOverride: { tools: ["read", "edit"] },
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError &&
        err.code === "READ_ONLY_TOOL_ESCALATION",
    );
    assert.throws(
      () =>
        resolveRoleOverrides(baseMonitor, {
          swarmOverride: { tools: ["swarm:read_board", "bash"] },
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError &&
        err.code === "READ_ONLY_TOOL_ESCALATION",
    );

    // Read-only workspaceMode escalation rejected
    assert.throws(
      () =>
        resolveRoleOverrides(baseVerifier, {
          swarmOverride: { workspaceMode: "branch" },
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError &&
        err.code === "READ_ONLY_WORKSPACE_ESCALATION",
    );

    // Invalid contract value (negative maxTokens) rejected
    assert.throws(
      () =>
        resolveRoleOverrides(basePrdLead, {
          swarmOverride: { budget: { maxTokens: -10 } },
        }),
      (err: unknown) => err instanceof ContractValidationError,
    );
  });
});

describe("roles.ts — idempotent auto-created SwarmBoard on PRD init", () => {
  it("auto-creates a linked SwarmBoard with standing roles ready and zero auto-started bots, idempotently", () => {
    const store = new SwarmStore();
    const expectedBoardId = buildPrdBoardId("proj-demo", "PRD-bench-demo");

    const first = ensurePrdSwarmBoard(store, {
      projectId: "proj-demo",
      prdId: "PRD-bench-demo",
      revision: 2,
      prdPath: "prds/bench-demo.md",
      readyTasks: 3,
    });

    assert.equal(first.created, true);
    assert.equal(first.skippedByPolicy, false);
    assert.equal(first.boardId, expectedBoardId);
    assert.equal(first.prdPath, "prds/bench-demo.md");
    assert.equal(first.roles.length, 4);
    assert.ok(first.board);
    assert.equal(validateSwarmBoard(first.board).ok, true);
    assert.deepEqual(first.board.members, []);
    assert.deepEqual(first.board.posts, []);
    assert.equal(first.board.status, "active");
    assert.ok(first.board.goal.includes("PRD-bench-demo"));
    assert.ok(first.board.goal.includes("rev 2"));
    assert.ok(first.board.goal.includes("prds/bench-demo.md"));
    assert.deepEqual(first.board.stateLink, {
      projectId: "proj-demo",
      prdId: "PRD-bench-demo",
      revision: 2,
      openDecisions: 0,
      readyTasks: 3,
      activeClaims: 0,
      lastEventSeq: 0,
    });

    // Repeated calls for the same PRD are idempotent and never duplicate boards or start bots
    const second = ensurePrdSwarmBoard(store, {
      projectId: "proj-demo",
      prdId: "PRD-bench-demo",
      revision: 2,
      prdPath: "prds/bench-demo.md",
    });
    assert.equal(second.created, false);
    assert.equal(second.skippedByPolicy, false);
    assert.equal(second.boardId, expectedBoardId);
    assert.deepEqual(second.board?.members, []);
    assert.equal(store.listBoards().length, 1);
    assert.equal(store.listRoles({ source: ROLE_SOURCE_ANVIL_STATE }).length, 4);
  });

  it("honors policy.autoCreateBoardOnPrdInit = false without creating a board", () => {
    const store = new SwarmStore({
      policy: {
        ...createDefaultPolicyConfig(),
        autoCreateBoardOnPrdInit: false,
      },
    });

    const result = ensurePrdSwarmBoard(store, {
      projectId: "proj-demo",
      prdId: "PRD-disabled",
      prdPath: "prds/disabled.md",
    });

    assert.equal(result.created, false);
    assert.equal(result.skippedByPolicy, true);
    assert.equal(result.boardId, null);
    assert.equal(result.board, null);
    assert.equal(result.roles.length, 4);
    assert.equal(store.listBoards().length, 0);
  });

  it("rejects invalid PRD initialization inputs fail closed", () => {
    const store = new SwarmStore();

    assert.throws(
      () =>
        ensurePrdSwarmBoard(store, {
          projectId: "proj-demo",
          prdId: "PRD-bad",
          revision: 0,
        }),
      (err: unknown) => err instanceof ContractValidationError,
    );

    assert.throws(
      () =>
        ensurePrdSwarmBoard(store, {
          projectId: "proj-demo",
          prdId: "PRD-bad-path",
          prdPath: "   ",
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError &&
        err.code === "INVALID_PRD_INIT_INPUT",
    );
  });
});

describe("roles.ts — R1 review regressions (F001, F002, F004, F005)", () => {
  it("F001: hireInheritedMember enforces read-only workspaceMode and policy budget.allowedProviders", () => {
    const store = new SwarmStore();
    const registry = new RoleInheritanceRegistry(store);
    const { boardId } = registry.ensurePrdBoard({
      projectId: "proj-demo",
      prdId: "PRD-f001",
    });
    assert.ok(boardId);

    // Read-only standing roles cannot be hired into writable branch/share worktrees
    for (const roleId of READ_ONLY_STANDING_ROLE_IDS) {
      for (const badMode of ["branch", "share"] as const) {
        assert.throws(
          () =>
            registry.hireInheritedMember({
              boardId,
              name: `${roleId}-${badMode}`,
              roleId,
              workspaceMode: badMode,
            }),
          (err: unknown) =>
            err instanceof RoleOverrideError &&
            err.code === "READ_ONLY_WORKSPACE_ESCALATION",
        );
      }
    }

    // Caller-supplied budget.allowedProviders outside policy.allowedProviders is rejected
    assert.throws(
      () =>
        registry.hireInheritedMember({
          boardId,
          name: "impl-1",
          roleId: "implementer",
          budget: { allowedProviders: ["anvil", "openrouter"] },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "PROVIDER_NOT_ALLOWED",
    );

    // Valid implementer hire in share mode succeeds
    const impl = registry.hireInheritedMember({
      boardId,
      name: "impl-1",
      roleId: "implementer",
      workspaceMode: "share",
    });
    assert.equal(impl.workspaceMode, "share");
    assert.equal(impl.roleSource, ROLE_SOURCE_ANVIL_STATE);
  });

  it("F002: explicit swarm meteredOptIn=false and explicit hire-time metered model do not inherit project consent", () => {
    const meteredPolicy = {
      ...createDefaultPolicyConfig(),
      allowedProviders: ["anvil", "openrouter"],
      meteredProviders: ["openrouter"],
      requireOptInForMetered: true,
    };
    const baseImpl = createStandingRoleBlueprint("implementer", meteredPolicy);

    // Explicit swarm opt-out (meteredOptIn: false) must beat inherited project meteredOptIn: true
    assert.throws(
      () =>
        resolveRoleOverrides(baseImpl, {
          policy: meteredPolicy,
          projectOverride: {
            model: "openrouter/model-a",
            budget: { allowedProviders: ["anvil", "openrouter"] },
            meteredOptIn: true,
          },
          swarmOverride: {
            meteredOptIn: false,
          },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "METERED_PROVIDER_OPT_IN_REQUIRED",
    );

    // Explicit hire-time metered model must require explicit hire-time meteredOptIn: true
    const store = new SwarmStore({ policy: meteredPolicy });
    const registry = new RoleInheritanceRegistry(store);
    const { boardId } = registry.ensurePrdBoard({
      projectId: "proj-demo",
      prdId: "PRD-f002",
    });
    assert.ok(boardId);

    registry.setProjectOverride("implementer", {
      model: "openrouter/model-a",
      budget: { allowedProviders: ["anvil", "openrouter"] },
      meteredOptIn: true,
    });

    assert.throws(
      () =>
        registry.hireInheritedMember({
          boardId,
          name: "impl-unconsented",
          roleId: "implementer",
          model: "openrouter/model-b",
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "METERED_PROVIDER_OPT_IN_REQUIRED",
    );

    // With explicit hire-time opt-in, hiring succeeds
    const consented = registry.hireInheritedMember({
      boardId,
      name: "impl-consented",
      roleId: "implementer",
      model: "openrouter/model-b",
      meteredOptIn: true,
    });
    assert.equal(consented.model, "openrouter/model-b");
  });

  it("F004: buildPrdBoardId is deterministic, collision-resistant, <= 64 ASCII chars, and WorktreeManager-safe", () => {
    const safeSegmentPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
    const cases: Array<[string, string]> = [
      ["proj-demo", "PRD-bench-demo"],
      ["a", "b:c"],
      ["a:b", "c"],
      ["a-b", "c"],
      ["a", "b-c"],
      ["a%3Ab", "c"],
      ["..proj..", "..prd.."],
      ["p".repeat(64), `${"q".repeat(63)}1`],
      ["p".repeat(64), `${"q".repeat(63)}2`],
      ["p".repeat(64), `${"q".repeat(31)}🚀${"z".repeat(30)}`],
      ["🚀", "🔥"],
    ];

    const seen = new Set<string>();
    for (const [proj, prd] of cases) {
      const id = buildPrdBoardId(proj, prd);
      assert.equal(id, buildPrdBoardId(proj, prd), "must be deterministic");
      assert.ok(id.length <= 64, `expected <= 64 chars, got ${id.length}: ${id}`);
      assert.match(id, safeSegmentPattern);
      assert.equal(id.includes(".."), false);
      assert.equal(seen.has(id), false, `collision detected for (${proj}, ${prd}): ${id}`);
      seen.add(id);
    }

    // Two distinct max-length PRDs both create distinct boards in SwarmStore
    const longProj = "p".repeat(64);
    const longPrd1 = `${"q".repeat(63)}1`;
    const longPrd2 = `${"q".repeat(63)}2`;
    const store = new SwarmStore();
    const res1 = ensurePrdSwarmBoard(store, {
      projectId: longProj,
      prdId: longPrd1,
    });
    const res2 = ensurePrdSwarmBoard(store, {
      projectId: longProj,
      prdId: longPrd2,
    });
    assert.equal(res1.created, true);
    assert.equal(res2.created, true);
    assert.notEqual(res1.boardId, res2.boardId);
    assert.equal(store.listBoards().length, 2);
  });

  it("F005: clearProjectOverride revalidates dependent swarm overrides fail closed", () => {
    const meteredPolicy = {
      ...createDefaultPolicyConfig(),
      allowedProviders: ["anvil", "openrouter"],
      meteredProviders: ["openrouter"],
      requireOptInForMetered: true,
    };
    const store = new SwarmStore({ policy: meteredPolicy });
    const registry = new RoleInheritanceRegistry(store);
    const { boardId } = registry.ensurePrdBoard({
      projectId: "proj-demo",
      prdId: "PRD-f005",
    });
    assert.ok(boardId);

    // Base role budget only allows ["anvil"]; project override adds "openrouter"
    const baseImpl = store.getRole("implementer")!;
    store.putRole({
      ...baseImpl,
      budget: { ...baseImpl.budget, allowedProviders: ["anvil"] },
    });
    registry.setProjectOverride("implementer", {
      budget: { allowedProviders: ["anvil", "openrouter"] },
    });
    // Swarm override selects an openrouter model relying on project budget allowlist
    registry.setSwarmOverride(boardId, "implementer", {
      model: "openrouter/model-a",
      meteredOptIn: true,
    });

    // Clearing project override must fail closed instead of leaving swarm override broken
    assert.throws(
      () => registry.clearProjectOverride("implementer"),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "ROLE_PROVIDER_NOT_ALLOWED",
    );
    assert.ok(registry.getProjectOverride("implementer"));
    assert.equal(
      registry.resolveRole("implementer", boardId).role.model,
      "openrouter/model-a",
    );

    // Once swarm override is cleared, clearing project override succeeds cleanly
    assert.equal(registry.clearSwarmOverride(boardId, "implementer"), true);
    assert.equal(registry.clearProjectOverride("implementer"), true);
    assert.equal(registry.getProjectOverride("implementer"), undefined);
  });
});

describe("roles.ts — R2/R4 review regressions (WorktreeManager boardId compatibility & defaultModel fallback)", () => {
  it("R4-F001: auto-created PRD board IDs work directly with WorktreeManager.createWorktree", () => {
    const tempBase = mkdtempSync(join(tmpdir(), "anvil-roles-wt-"));
    try {
      const repoRoot = join(tempBase, "repo");
      execFileSync("git", ["init", "-b", "main", repoRoot], { stdio: "pipe" });
      execFileSync("git", ["-C", repoRoot, "config", "user.name", "Test Bot"], {
        stdio: "pipe",
      });
      execFileSync(
        "git",
        ["-C", repoRoot, "config", "user.email", "bot@example.test"],
        { stdio: "pipe" },
      );
      writeFileSync(join(repoRoot, "README.md"), "seed\n", "utf8");
      execFileSync("git", ["-C", repoRoot, "add", "README.md"], {
        stdio: "pipe",
      });
      execFileSync("git", ["-C", repoRoot, "commit", "-m", "init"], {
        stdio: "pipe",
      });

      const store = new SwarmStore();
      const prdBoard = ensurePrdSwarmBoard(store, {
        projectId: "proj:demo/with..dots",
        prdId: "PRD-bench-state-and-swarm:🚀",
      });
      assert.ok(prdBoard.boardId);

      const worktreeManager = new WorktreeManager({ repoRoot });
      const wtInfo = worktreeManager.createWorktree({
        mode: "inherit",
        boardId: prdBoard.boardId,
        memberName: "prd-lead-1",
      });
      assert.equal(wtInfo.mode, "inherit");
      assert.equal(wtInfo.managed, false);
    } finally {
      rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it("R2-F002: hireInheritedMember falls back to policy.defaultModel and validates budget when resolved role.model is null", () => {
    const policy = {
      ...createDefaultPolicyConfig(),
      allowedProviders: ["anvil", "local-alt"],
    };
    const store = new SwarmStore({ policy });
    const registry = new RoleInheritanceRegistry(store);
    const { boardId } = registry.ensurePrdBoard({
      projectId: "proj-demo",
      prdId: "PRD-r2-f002",
    });
    assert.ok(boardId);

    // Override role model to null ("defer to policy.defaultModel at hire time")
    registry.setSwarmOverride(boardId, "implementer", { model: null });
    assert.equal(registry.resolveRole("implementer", boardId).role.model, null);

    // Omitting input.model must resolve to policy.defaultModel (not literal null)
    const member = registry.hireInheritedMember({
      boardId,
      name: "impl-default-fallback",
      roleId: "implementer",
    });
    assert.equal(member.model, "anvil/llm.primary");

    // Passing a budget that excludes policy.defaultModel's provider must fail closed
    assert.throws(
      () =>
        registry.hireInheritedMember({
          boardId,
          name: "impl-bad-budget",
          roleId: "implementer",
          budget: { allowedProviders: ["local-alt"] },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "ROLE_PROVIDER_NOT_ALLOWED",
    );
  });
});

describe("roles.ts — T802 package ./roles export & canonical tool ID alignment", () => {
  it("resolves package self-import @anvil-bench/pi-roam-anvil-swarm/roles cleanly", async () => {
    const rolesMod = await import("@anvil-bench/pi-roam-anvil-swarm/roles");
    assert.deepEqual([...rolesMod.STANDING_ROLE_IDS], [...STANDING_ROLE_IDS]);
    assert.equal(rolesMod.RoleInheritanceRegistry, RoleInheritanceRegistry);
    assert.equal(typeof rolesMod.canonicalizeToolId, "function");
    assert.ok(Array.isArray(rolesMod.CANONICAL_TOOL_IDS));
    assert.ok(rolesMod.CANONICAL_TOOL_IDS.includes("read"));
    assert.ok(rolesMod.CANONICAL_TOOL_IDS.includes("test_runner"));
    assert.ok(rolesMod.CANONICAL_TOOL_IDS.includes("swarm:read_board"));
    assert.ok(rolesMod.CANONICAL_TOOL_IDS.includes("swarm:post_board"));
  });

  it("canonicalizes tool aliases in overrides and blocks aliased mutating tools on read-only roles", async () => {
    const rolesMod = await import("@anvil-bench/pi-roam-anvil-swarm/roles");
    assert.equal(rolesMod.canonicalizeToolId("read_file"), "read");
    assert.equal(rolesMod.canonicalizeToolId("write_file"), "write");
    assert.equal(rolesMod.canonicalizeToolId("edit_file"), "edit");
    assert.equal(rolesMod.canonicalizeToolId("run_command"), "bash");
    assert.equal(rolesMod.canonicalizeToolId("run_tests"), "test_runner");

    const baseVerifier = createStandingRoleBlueprint("verifier");
    const resolved = resolveRoleOverrides(baseVerifier, {
      swarmOverride: {
        tools: ["read_file", "run_tests", "read", "swarm:read_board"],
      },
    });
    assert.deepEqual(resolved.role.tools, [
      "read",
      "test_runner",
      "swarm:read_board",
    ]);

    // Aliased mutating tool ("edit_file" -> "edit") is still rejected on read-only role.
    assert.throws(
      () =>
        resolveRoleOverrides(baseVerifier, {
          swarmOverride: { tools: ["read_file", "edit_file"] },
        }),
      (err: unknown) =>
        err instanceof RoleOverrideError &&
        err.code === "READ_ONLY_TOOL_ESCALATION",
    );
  });
});
