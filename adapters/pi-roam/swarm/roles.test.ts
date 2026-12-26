import assert from "node:assert/strict";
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
