import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  BOARD_CHORD_KIND,
  CHORD_KIND_BOARD,
  CHORD_KIND_DESCRIPTORS,
  CHORD_KIND_POLICY,
  CHORD_KIND_ROLE,
  CONTRACT_LIMITS,
  ContractValidationError,
  POLICY_CHORD_KIND,
  ROLE_CHORD_KIND,
  ROLE_SOURCE_ANVIL_STATE,
  SWARM_SCHEMA_ID,
  assertAnvilStateLink,
  assertBoardPost,
  assertPolicyConfig,
  assertRoleBudget,
  assertRoleSpec,
  assertSwarmBoard,
  assertSwarmMember,
  validateAnvilStateLink,
  validateBoardPost,
  validatePolicyConfig,
  validateRoleBudget,
  validateRoleSpec,
  validateSwarmBoard,
  validateSwarmMember,
} from "./contract.ts";
import type {
  AnvilStateLink,
  BoardPost,
  PolicyConfig,
  RoleBudget,
  RoleSpec,
  SwarmBoard,
  SwarmMember,
} from "./contract.ts";
import {
  MENTION_ALL,
  MENTION_COORDINATOR,
  extractMentions,
  isValidMentionHandle,
  mentionsTargetMember,
} from "./mentions.ts";
import {
  DEFAULT_POLICY_CONFIG,
  PolicyViolationError,
  assertModelAllowed,
  assertPolicyEnforceable,
  createDefaultPolicyConfig,
  createDefaultRoleBudget,
  effectiveMaxTokens,
  memberTokenLimit,
  evaluateModelAccess,
  extractModelProvider,
  mergePolicyConfig,
  resolvePolicyConfig,
} from "./policy.ts";
import { SwarmStore, SwarmStoreError } from "./server.ts";
import type { SwarmStoreEvent } from "./server.ts";

function makeRole(overrides: Partial<RoleSpec> = {}): RoleSpec {
  return {
    roleId: "implementer",
    title: "Implementer",
    source: ROLE_SOURCE_ANVIL_STATE,
    instructions: "Claim assigned tasks, implement cleanly, and run tests.",
    tools: ["read_file", "edit_file", "run_command"],
    workspaceMode: "branch",
    model: "anvil/llm.primary",
    budget: {
      allowedProviders: ["anvil"],
      maxTokens: 200000,
      onLimit: "pause",
    },
    wakeOn: ["mention"],
    memoryScope: "swarm",
    ...overrides,
  };
}

function makeMember(overrides: Partial<SwarmMember> = {}): SwarmMember {
  return {
    name: "impl-1",
    roleId: "implementer",
    roleTitle: "Implementer",
    roleSource: ROLE_SOURCE_ANVIL_STATE,
    conversation: "conv-impl-1",
    workspaceMode: "branch",
    worktreePath: "/sandbox/data/worktrees/impl-1",
    model: "anvil/llm.primary",
    budget: {
      allowedProviders: ["anvil"],
      maxTokens: 200000,
      onLimit: "pause",
    },
    tokensUsed: 0,
    paused: false,
    fallbackActive: false,
    archived: false,
    joinedAt: 1700000000000,
    ...overrides,
  };
}

function makePost(overrides: Partial<BoardPost> = {}): BoardPost {
  return {
    seq: 1,
    at: 1700000001000,
    from: "operator",
    kind: "brief",
    body: "@impl-1 claim task T402",
    mentions: ["impl-1"],
    requestId: "req-1",
    ...overrides,
  };
}

function makeStateLink(overrides: Partial<AnvilStateLink> = {}): AnvilStateLink {
  return {
    projectId: "anvil-bench",
    prdId: "PRD-bench-state-and-swarm",
    revision: 1,
    openDecisions: 0,
    readyTasks: 3,
    activeClaims: 1,
    lastEventSeq: 42,
    ...overrides,
  };
}

describe("contract.ts — schema parity with contracts/swarm-board.v1.json", () => {
  it("matches $id, $defs keys, enums, and bounds in contracts/swarm-board.v1.json", () => {
    const schemaPath = resolve(
      import.meta.dirname,
      "../../../contracts/swarm-board.v1.json",
    );
    const schema = JSON.parse(readFileSync(schemaPath, "utf8")) as {
      $id: string;
      $defs: Record<string, Record<string, unknown>>;
    };

    assert.equal(schema.$id, SWARM_SCHEMA_ID);
    assert.deepEqual(
      Object.keys(schema.$defs).sort(),
      [
        "AnvilStateLink",
        "BoardPost",
        "BoardPostKind",
        "BudgetLimitAction",
        "MemoryScope",
        "PolicyConfig",
        "RoleBudget",
        "RoleSpec",
        "SwarmBoard",
        "SwarmMember",
        "SwarmStatus",
        "WorkspaceMode",
      ].sort(),
    );

    assert.equal(CHORD_KIND_ROLE, "anvil.swarm.role");
    assert.equal(CHORD_KIND_BOARD, "anvil.swarm.board");
    assert.equal(CHORD_KIND_POLICY, "anvil.swarm.policy");
    assert.equal(CHORD_KIND_DESCRIPTORS[CHORD_KIND_ROLE], ROLE_CHORD_KIND);
    assert.equal(CHORD_KIND_DESCRIPTORS[CHORD_KIND_BOARD], BOARD_CHORD_KIND);
    assert.equal(CHORD_KIND_DESCRIPTORS[CHORD_KIND_POLICY], POLICY_CHORD_KIND);

    const boardPostProps = schema.$defs.BoardPost.properties as Record<
      string,
      Record<string, unknown>
    >;
    assert.equal(boardPostProps.from.maxLength, 64);
    assert.equal(CONTRACT_LIMITS.postFromMaxLen, 64);
  });

  it("validates valid instances of every contract definition", () => {
    const budget: RoleBudget = {
      allowedProviders: ["anvil"],
      maxTokens: 0,
      onLimit: "fallback-local",
    };
    assert.equal(validateRoleBudget(budget).ok, true);
    assert.deepEqual(assertRoleBudget(budget), budget);

    const role = makeRole({ instructions: "", model: null });
    assert.equal(validateRoleSpec(role).ok, true);
    assert.deepEqual(assertRoleSpec(role), role);

    const minimalPolicy: PolicyConfig = {
      defaultModel: "anvil/llm.primary",
      allowedProviders: ["anvil"],
      meteredProviders: [],
      requireOptInForMetered: true,
      maxWorkers: 4,
      defaultOnLimit: "pause",
    };
    assert.equal(validatePolicyConfig(minimalPolicy).ok, true);
    assert.deepEqual(assertPolicyConfig(minimalPolicy), minimalPolicy);

    const fullPolicy: PolicyConfig = {
      ...minimalPolicy,
      defaultMaxTokens: 200000,
      monitorIntervalSeconds: 300,
      autoCreateBoardOnPrdInit: true,
    };
    assert.equal(validatePolicyConfig(fullPolicy).ok, true);

    const member = makeMember({
      conversation: null,
      worktreePath: null,
      model: null,
    });
    assert.equal(validateSwarmMember(member).ok, true);
    assert.deepEqual(assertSwarmMember(member), member);

    const post = makePost({ requestId: null });
    assert.equal(validateBoardPost(post).ok, true);
    assert.deepEqual(assertBoardPost(post), post);

    const link = makeStateLink();
    assert.equal(validateAnvilStateLink(link).ok, true);
    assert.deepEqual(assertAnvilStateLink(link), link);

    const board: SwarmBoard = {
      goal: "",
      status: "active",
      members: [member],
      posts: [post],
      stateLink: link,
    };
    assert.equal(validateSwarmBoard(board).ok, true);
    assert.deepEqual(assertSwarmBoard(board), board);
  });

  it("rejects additionalProperties: false violations across all object defs", () => {
    assert.equal(
      validateRoleBudget({
        allowedProviders: ["anvil"],
        maxTokens: 100,
        onLimit: "pause",
        extra: true,
      }).ok,
      false,
    );
    assert.equal(
      validateRoleSpec({ ...makeRole(), unexpected: 1 }).ok,
      false,
    );
    assert.equal(
      validatePolicyConfig({ ...createDefaultPolicyConfig(), extra: "no" }).ok,
      false,
    );
    assert.equal(
      validateSwarmMember({ ...makeMember(), extra: "no" }).ok,
      false,
    );
    assert.equal(
      validateBoardPost({ ...makePost(), extra: "no" }).ok,
      false,
    );
    assert.equal(
      validateAnvilStateLink({ ...makeStateLink(), extra: 1 }).ok,
      false,
    );
    assert.equal(
      validateSwarmBoard({
        goal: "Ship T402",
        status: "active",
        members: [],
        posts: [],
        boardId: "not-in-schema",
      }).ok,
      false,
    );
  });

  it("enforces exact field length, integer, enum, and nullability bounds", () => {
    // RoleBudget bounds
    assert.equal(
      validateRoleBudget({
        allowedProviders: [""],
        maxTokens: 10,
        onLimit: "pause",
      }).ok,
      false,
    );
    assert.equal(
      validateRoleBudget({
        allowedProviders: ["a".repeat(65)],
        maxTokens: 10,
        onLimit: "pause",
      }).ok,
      false,
    );
    assert.equal(
      validateRoleBudget({
        allowedProviders: ["anvil"],
        maxTokens: -1,
        onLimit: "pause",
      }).ok,
      false,
    );
    assert.equal(
      validateRoleBudget({
        allowedProviders: ["anvil"],
        maxTokens: 12.5,
        onLimit: "pause",
      }).ok,
      false,
    );

    // RoleSpec bounds
    assert.equal(validateRoleSpec(makeRole({ roleId: "" })).ok, false);
    assert.equal(
      validateRoleSpec(makeRole({ roleId: "r".repeat(49) })).ok,
      false,
    );
    assert.equal(
      validateRoleSpec(makeRole({ instructions: "x".repeat(64001) })).ok,
      false,
    );
    assert.equal(
      validateRoleSpec(makeRole({ model: "" })).ok,
      false,
    );
    assert.equal(
      validateRoleSpec(makeRole({ workspaceMode: "fork" as never })).ok,
      false,
    );

    // PolicyConfig bounds
    assert.equal(
      validatePolicyConfig({ ...createDefaultPolicyConfig(), maxWorkers: 0 }).ok,
      false,
    );
    assert.equal(
      validatePolicyConfig({ ...createDefaultPolicyConfig(), maxWorkers: 65 }).ok,
      false,
    );
    assert.equal(
      validatePolicyConfig({
        ...createDefaultPolicyConfig(),
        monitorIntervalSeconds: 29,
      }).ok,
      false,
    );
    assert.equal(
      validatePolicyConfig({
        ...createDefaultPolicyConfig(),
        defaultMaxTokens: null as never,
      }).ok,
      false,
    );

    // BoardPost bounds
    assert.equal(validateBoardPost(makePost({ seq: 0 })).ok, false);
    assert.equal(validateBoardPost(makePost({ at: -1 })).ok, false);
    assert.equal(validateBoardPost(makePost({ from: "" })).ok, false);
    assert.equal(
      validateBoardPost(makePost({ from: "u".repeat(64) })).ok,
      true,
    );
    assert.equal(
      validateBoardPost(makePost({ from: "u".repeat(65) })).ok,
      false,
    );
    assert.equal(validateBoardPost(makePost({ body: "" })).ok, false);
    assert.equal(
      validateBoardPost(makePost({ body: "b".repeat(64001) })).ok,
      false,
    );
    assert.equal(validateBoardPost(makePost({ requestId: "" })).ok, false);
    assert.equal(
      validateBoardPost(makePost({ requestId: "q".repeat(129) })).ok,
      false,
    );

    // AnvilStateLink bounds
    assert.equal(validateAnvilStateLink(makeStateLink({ revision: 0 })).ok, false);
    assert.equal(
      validateAnvilStateLink(makeStateLink({ readyTasks: -1 })).ok,
      false,
    );

    // SwarmBoard bounds
    assert.equal(
      validateSwarmBoard({
        goal: "g".repeat(4001),
        status: "active",
        members: [],
        posts: [],
      }).ok,
      false,
    );
    assert.equal(
      validateSwarmBoard({
        goal: "ok",
        status: "active",
        members: [],
        posts: [],
        stateLink: null as never,
      }).ok,
      false,
    );

    // ContractValidationError thrown by assert*
    assert.throws(
      () => assertBoardPost(makePost({ seq: 0 })),
      (err: unknown) =>
        err instanceof ContractValidationError &&
        err.schemaDef === "BoardPost" &&
        err.issues.length > 0,
    );
  });
});

describe("mentions.ts — deterministic @mention extraction", () => {
  it("extracts valid handles deduplicated in first-appearance order", () => {
    const body =
      "@coordinator please notify @prd-lead, @impl_1, @verifier, and @all; cc @prd-lead again (@impl_1).";
    assert.deepEqual(extractMentions(body), [
      MENTION_COORDINATOR,
      "prd-lead",
      "impl_1",
      "verifier",
      MENTION_ALL,
    ]);
  });

  it("ignores handles inside inline and fenced code", () => {
    assert.deepEqual(extractMentions("[**@lead**](docs(a)/@all) @peer"), ["lead", "peer"]);
    assert.deepEqual(extractMentions("``a ` @all`` @lead\n~~~~\n@all\n~~~~\n````\n```\n@all\n````\n@peer"), ["lead", "peer"]);
    assert.deepEqual(extractMentions("```@all``` @lead"), ["lead"]);
    assert.deepEqual(extractMentions("`broken\n\n@lead\n\nend`"), ["lead"]);
    assert.deepEqual(extractMentions("    @all\n\n[x](docs(a(b))/@peer) <https://bench.example.test/@all>@lead"), ["lead"]);
    assert.deepEqual(extractMentions("[guide](https://bench.example.test/@all) @lead"), ["lead"]);
    assert.deepEqual(extractMentions("@lead example `@all`\n```txt\n@verifier\n```\n@peer"), ["lead", "peer"]);
  });

  it("excludes email addresses and malformed or over-long handles", () => {
    const body = [
      "Contact alice@example.test or bob.smith+dev@bench.example.test.",
      "Do not match @@verifier or @alice@example.test or @MixedCase.",
      `Too long: @${"a".repeat(33)}`,
      `Exact max 32: @${"b".repeat(32)}`,
      "Punctuation: (@prd-lead) cc:@verifier, done @impl-1!",
    ].join(" ");

    assert.deepEqual(extractMentions(body), [
      "b".repeat(32),
      "prd-lead",
      "verifier",
      "impl-1",
    ]);
  });

  it("validates handles and checks member targeting including @all", () => {
    assert.equal(isValidMentionHandle("impl-1"), true);
    assert.equal(isValidMentionHandle("a"), true);
    assert.equal(isValidMentionHandle("a".repeat(32)), true);
    assert.equal(isValidMentionHandle("a".repeat(33)), false);
    assert.equal(isValidMentionHandle("-leading-dash"), false);
    assert.equal(isValidMentionHandle("Upper"), false);

    assert.equal(mentionsTargetMember(["verifier"], "verifier"), true);
    assert.equal(mentionsTargetMember(["verifier"], "impl-1"), false);
    assert.equal(mentionsTargetMember(["all"], "impl-1"), true);
  });
});

describe("policy.ts — defaults, provider allowlist, and metered opt-in", () => {
  it("exposes exact PRD default PolicyConfig values", () => {
    const policy = createDefaultPolicyConfig();
    assert.deepEqual(policy, {
      defaultModel: "anvil/llm.primary",
      allowedProviders: ["anvil"],
      meteredProviders: [],
      requireOptInForMetered: true,
      maxWorkers: 4,
      defaultOnLimit: "pause",
      defaultMaxTokens: 200000,
      ownerTokenBudgetsEnabled: true,
      monitorIntervalSeconds: 300,
      autoCreateBoardOnPrdInit: true,
    });
    assert.deepEqual(DEFAULT_POLICY_CONFIG, policy);
  });

  it("fills schema defaults in resolvePolicyConfig and merges overrides cleanly", () => {
    const resolved = resolvePolicyConfig({
      defaultModel: "anvil/llm.primary",
      allowedProviders: ["anvil"],
      meteredProviders: [],
      requireOptInForMetered: true,
      maxWorkers: 2,
      defaultOnLimit: "fallback-local",
    });
    assert.equal(resolved.defaultMaxTokens, 200000);
    assert.equal(resolved.monitorIntervalSeconds, 300);
    assert.equal(resolved.autoCreateBoardOnPrdInit, true);

    const merged = mergePolicyConfig(resolved, {
      maxWorkers: 6,
      defaultMaxTokens: 500000,
    });
    assert.equal(merged.maxWorkers, 6);
    assert.equal(merged.defaultMaxTokens, 500000);
    assert.equal(merged.defaultOnLimit, "fallback-local");
  });

  it("fails closed on malformed models, unallowed providers, and metered providers without opt-in", () => {
    assert.equal(extractModelProvider("anvil/llm.primary"), "anvil");
    assert.equal(extractModelProvider("no-slash"), null);
    assert.equal(extractModelProvider("/missing-provider"), null);
    assert.equal(extractModelProvider("anvil/"), null);
    assert.equal(extractModelProvider(" anvil/llm.primary"), null);

    const policy = resolvePolicyConfig({
      defaultModel: "anvil/llm.primary",
      allowedProviders: ["anvil", "openrouter"],
      meteredProviders: ["openrouter"],
      requireOptInForMetered: true,
      maxWorkers: 4,
      defaultOnLimit: "pause",
    });

    // Local allowed model succeeds
    assert.deepEqual(evaluateModelAccess("anvil/llm.primary", policy), {
      allowed: true,
      provider: "anvil",
      metered: false,
    });

    // Unallowed provider fails closed even with meteredOptIn: true
    const deniedProvider = evaluateModelAccess("external/gpt-x", policy, {
      meteredOptIn: true,
    });
    assert.equal(deniedProvider.allowed, false);
    if (!deniedProvider.allowed) {
      assert.equal(deniedProvider.code, "PROVIDER_NOT_ALLOWED");
    }

    // Metered provider denied without opt-in
    const deniedMetered = evaluateModelAccess("openrouter/model-a", policy);
    assert.equal(deniedMetered.allowed, false);
    if (!deniedMetered.allowed) {
      assert.equal(deniedMetered.code, "METERED_PROVIDER_OPT_IN_REQUIRED");
    }

    // Metered provider allowed only with explicit opt-in
    assert.deepEqual(
      evaluateModelAccess("openrouter/model-a", policy, { meteredOptIn: true }),
      { allowed: true, provider: "openrouter", metered: true },
    );

    // Role budget allowlist further restricts providers
    const roleBudget = createDefaultRoleBudget(createDefaultPolicyConfig());
    assert.throws(
      () =>
        assertModelAllowed("openrouter/model-a", policy, {
          budget: roleBudget,
          meteredOptIn: true,
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "ROLE_PROVIDER_NOT_ALLOWED",
    );

    // Policy whose defaultModel is metered under requireOptInForMetered fails closed
    assert.throws(
      () =>
        assertPolicyEnforceable({
          ...policy,
          defaultModel: "openrouter/model-a",
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "INVALID_DEFAULT_MODEL",
    );

    const uncapped = { ...policy, ownerTokenBudgetsEnabled: false };
    const worker = makeMember({ conversation: "project:example" });
    assert.equal(memberTokenLimit(worker, uncapped), 0);
    assert.equal(memberTokenLimit(worker, { ...uncapped, meteredProviders: ["anvil"] }), 200000);
    assert.equal(memberTokenLimit(makeMember({ model: "external/model" }), uncapped), 200000);

    // effectiveMaxTokens falls back to policy.defaultMaxTokens when budget.maxTokens === 0
    assert.equal(
      effectiveMaxTokens(
        { allowedProviders: ["anvil"], maxTokens: 0, onLimit: "pause" },
        policy,
      ),
      200000,
    );
    assert.equal(
      effectiveMaxTokens(
        { allowedProviders: ["anvil"], maxTokens: 5000, onLimit: "pause" },
        policy,
      ),
      5000,
    );
  });
});

describe("server.ts — SwarmStore CRUD, idempotency, lifecycle, budgets, and snapshots", () => {
  it("manages role CRUD preserving source provenance (anvil.state) and board CRUD", () => {
    let clock = 1700000000000;
    const store = new SwarmStore({ now: () => (clock += 1000) });

    const prdLead = store.putRole(
      makeRole({
        roleId: "prd-lead",
        title: "PRD Lead",
        source: ROLE_SOURCE_ANVIL_STATE,
        workspaceMode: "inherit",
        tools: ["parse_prd", "show_prd", "list_tasks"],
      }),
    );
    assert.equal(prdLead.source, "anvil.state");

    const localRole = store.putRole(
      makeRole({
        roleId: "monitor",
        title: "Monitor",
        source: "local",
        workspaceMode: "inherit",
      }),
    );
    assert.equal(localRole.source, "local");

    assert.deepEqual(
      store.listRoles({ source: "anvil.state" }).map((r) => r.roleId),
      ["prd-lead"],
    );
    assert.deepEqual(
      store.listRoles().map((r) => r.roleId),
      ["monitor", "prd-lead"],
    );

    const board = store.createBoard({
      boardId: "swarm-t402",
      goal: "Ship anvil.swarm store",
      stateLink: makeStateLink(),
    });
    assert.equal(board.status, "active");
    assert.equal(board.stateLink?.prdId, "PRD-bench-state-and-swarm");
    assert.equal(validateSwarmBoard(board).ok, true);

    assert.throws(
      () => store.createBoard({ boardId: "swarm-t402" }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "BOARD_ALREADY_EXISTS",
    );

    const updated = store.updateBoard("swarm-t402", {
      status: "paused",
      stateLink: null,
    });
    assert.equal(updated.status, "paused");
    assert.equal(updated.stateLink, undefined);
    assert.equal(store.deleteRole("monitor"), true);
    assert.equal(store.deleteBoard("swarm-t402"), true);
  });

  it("enforces monotonic seq, automatic @mention extraction, idempotent requestId replay, and payload conflict rejection", () => {
    let clock = 1700000000000;
    const events: SwarmStoreEvent[] = [];
    const store = new SwarmStore({ now: () => (clock += 1000) });
    store.subscribe((e) => events.push(e));
    store.createBoard({ boardId: "b1", goal: "Coordinate delivery" });

    const first = store.postMessage({
      boardId: "b1",
      from: "operator",
      kind: "brief",
      body: "@prd-lead plan wave; notify alice@example.test and @verifier @prd-lead",
      requestId: "req-brief-1",
    });
    assert.equal(first.seq, 1);
    assert.deepEqual(first.mentions, ["prd-lead", "verifier"]);
    assert.equal(first.requestId, "req-brief-1");

    // Exact replay with same requestId returns original post with no duplicate seq or event
    const eventsBeforeReplay = events.length;
    const replayed = store.postMessage({
      boardId: "b1",
      from: "operator",
      kind: "brief",
      body: "@prd-lead plan wave; notify alice@example.test and @verifier @prd-lead",
      requestId: "req-brief-1",
    });
    assert.deepEqual(replayed, first);
    assert.equal(store.getPosts("b1").length, 1);
    assert.equal(events.length, eventsBeforeReplay);

    // Conflicting payload with same requestId fails closed
    assert.throws(
      () =>
        store.postMessage({
          boardId: "b1",
          from: "operator",
          kind: "brief",
          body: "Different body reusing requestId",
          requestId: "req-brief-1",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "REQUEST_ID_CONFLICT",
    );
    assert.equal(store.getPosts("b1").length, 1);

    // Next post advances monotonic seq to 2
    const second = store.postMessage({
      boardId: "b1",
      from: "prd-lead",
      kind: "decision",
      body: "@all wave ready",
      requestId: null,
    });
    assert.equal(second.seq, 2);
    assert.deepEqual(second.mentions, ["all"]);
    assert.equal(store.getPosts("b1", { sinceSeq: 1 }).length, 1);
  });

  it("uses the destination model's budget when the owner changes providers", () => {
    const store = new SwarmStore();
    const allowedProviders = ["anvil", "external"];
    store.updatePolicy({ allowedProviders, meteredProviders: ["external"], ownerTokenBudgetsEnabled: false });
    store.putRole(makeRole({ budget: { allowedProviders, maxTokens: 10, onLimit: "fallback-local" } }));
    const target = { boardId: "general", memberName: "impl" };
    store.createBoard({ boardId: target.boardId });
    store.hireMember({ boardId: target.boardId, name: target.memberName, roleId: "implementer" });
    store.recordUsage({ ...target, deltaTokens: 12 });
    assert.throws(
      () => store.setMemberModel({ ...target, model: "external/model", meteredOptIn: true }),
      (err: unknown) => err instanceof SwarmStoreError && err.code === "BUDGET_EXCEEDED",
    );
    const member = store.setMemberModel({ ...target, model: "anvil/llm.secondary" });
    assert.equal(member.model, "anvil/llm.secondary");
    assert.equal(member.tokensUsed, 12);
  });

  it("enforces recordUsage pause & fallback-local budgets with idempotent @coordinator alerts", () => {
    let clock = 1700000000000;
    const store = new SwarmStore({
      now: () => (clock += 1000),
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil", "openrouter"],
        meteredProviders: ["openrouter"],
        requireOptInForMetered: true,
        maxWorkers: 4,
        defaultOnLimit: "pause",
        defaultMaxTokens: 1000,
      },
    });

    store.putRole(
      makeRole({
        roleId: "implementer",
        source: ROLE_SOURCE_ANVIL_STATE,
        budget: {
          allowedProviders: ["anvil", "openrouter"],
          maxTokens: 0, // inherits policy.defaultMaxTokens (1000)
          onLimit: "pause",
        },
      }),
    );
    store.createBoard({ boardId: "b-budget", goal: "Budget guardrails" });

    // Member 1: inherits policy defaultMaxTokens (1000), onLimit: "pause"
    const m1 = store.hireMember({
      boardId: "b-budget",
      name: "impl-1",
      roleId: "implementer",
    });
    assert.equal(m1.roleSource, "anvil.state");
    assert.equal(m1.budget.maxTokens, 0);

    // Reject negative, NaN, Infinity, and non-integer deltas
    for (const badDelta of [-1, -100, Number.NaN, Number.POSITIVE_INFINITY, 1.5]) {
      assert.throws(
        () =>
          store.recordUsage({
            boardId: "b-budget",
            memberName: "impl-1",
            deltaTokens: badDelta,
          }),
        (err: unknown) =>
          err instanceof SwarmStoreError && err.code === "INVALID_DELTA_TOKENS",
      );
    }

    // Under limit
    const under = store.recordUsage({
      boardId: "b-budget",
      memberName: "impl-1",
      deltaTokens: 600,
    });
    assert.equal(under.member.tokensUsed, 600);
    assert.equal(under.effectiveLimit, 1000);
    assert.equal(under.limitReached, false);
    assert.equal(under.member.paused, false);
    assert.equal(under.alertPost, null);

    // Reaching inherited defaultMaxTokens (1000) triggers pause + kind:"budget" alert
    const hitPause = store.recordUsage({
      boardId: "b-budget",
      memberName: "impl-1",
      deltaTokens: 400,
    });
    assert.equal(hitPause.limitReached, true);
    assert.equal(hitPause.actionApplied, "pause");
    assert.equal(hitPause.member.paused, true);
    assert.equal(hitPause.member.fallbackActive, false);
    assert.ok(hitPause.alertPost !== null);
    assert.equal(hitPause.alertPost.kind, "budget");
    assert.ok(hitPause.alertPost.mentions.includes("coordinator"));
    assert.ok(hitPause.alertPost.mentions.includes("impl-1"));

    // Repeated post-limit usage does NOT spam duplicate budget alerts
    const postCountBefore = store.getPosts("b-budget").length;
    const repeatPause = store.recordUsage({
      boardId: "b-budget",
      memberName: "impl-1",
      deltaTokens: 250,
    });
    assert.equal(repeatPause.member.tokensUsed, 1250);
    assert.equal(repeatPause.member.paused, true);
    assert.equal(repeatPause.actionApplied, "none");
    assert.equal(repeatPause.alertPost, null);
    assert.equal(store.getPosts("b-budget").length, postCountBefore);

    // Resume fails closed while still over pause budget, succeeds after raising budget
    assert.throws(
      () => store.resumeMember({ boardId: "b-budget", memberName: "impl-1" }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "BUDGET_EXCEEDED",
    );
    store.updateMemberBudget({
      boardId: "b-budget",
      memberName: "impl-1",
      budget: { maxTokens: 2000 },
    });
    const resumed = store.resumeMember({
      boardId: "b-budget",
      memberName: "impl-1",
    });
    assert.equal(resumed.paused, false);

    // Member 2: fallback-local on metered provider with explicit opt-in
    const m2 = store.hireMember({
      boardId: "b-budget",
      name: "impl-2",
      roleId: "implementer",
      model: "openrouter/model-a",
      meteredOptIn: true,
      budget: {
        allowedProviders: ["anvil", "openrouter"],
        maxTokens: 500,
        onLimit: "fallback-local",
      },
    });
    assert.equal(m2.model, "openrouter/model-a");

    const hitFallback = store.recordUsage({
      boardId: "b-budget",
      memberName: "impl-2",
      deltaTokens: 550,
    });
    assert.equal(hitFallback.limitReached, true);
    assert.equal(hitFallback.actionApplied, "fallback-local");
    assert.equal(hitFallback.member.fallbackActive, true);
    assert.equal(hitFallback.member.paused, false);
    assert.equal(hitFallback.member.model, "anvil/llm.primary");
    assert.ok(hitFallback.alertPost !== null);
    assert.equal(hitFallback.alertPost.kind, "budget");
    assert.ok(hitFallback.alertPost.mentions.includes("coordinator"));

    // Repeated usage after fallback-local is also idempotent on alert
    const postsAfterFallback = store.getPosts("b-budget").length;
    const repeatFallback = store.recordUsage({
      boardId: "b-budget",
      memberName: "impl-2",
      deltaTokens: 100,
    });
    assert.equal(repeatFallback.alertPost, null);
    assert.equal(store.getPosts("b-budget").length, postsAfterFallback);
  });

  it("enforces maxWorkers cap, archive/restore slot reclamation, and metered provider opt-in on hire/setModel", () => {
    const store = new SwarmStore({
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil", "openrouter"],
        meteredProviders: ["openrouter"],
        requireOptInForMetered: true,
        maxWorkers: 2,
        defaultOnLimit: "pause",
      },
    });
    store.putRole(
      makeRole({
        roleId: "implementer",
        budget: {
          allowedProviders: ["anvil", "openrouter"],
          maxTokens: 5000,
          onLimit: "pause",
        },
      }),
    );
    store.createBoard({ boardId: "b-cap" });

    // Metered hire denied without meteredOptIn
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-cap",
          name: "impl-1",
          roleId: "implementer",
          model: "openrouter/model-a",
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "METERED_PROVIDER_OPT_IN_REQUIRED",
    );

    store.hireMember({ boardId: "b-cap", name: "impl-1", roleId: "implementer" });
    store.hireMember({ boardId: "b-cap", name: "impl-2", roleId: "implementer" });

    // 3rd active worker exceeds maxWorkers=2
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-cap",
          name: "impl-3",
          roleId: "implementer",
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "MAX_WORKERS_EXCEEDED",
    );

    // setModel fails closed on metered model without opt-in, succeeds with opt-in
    assert.throws(
      () =>
        store.setMemberModel({
          boardId: "b-cap",
          memberName: "impl-1",
          model: "openrouter/model-a",
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "METERED_PROVIDER_OPT_IN_REQUIRED",
    );
    const upgraded = store.setMemberModel({
      boardId: "b-cap",
      memberName: "impl-1",
      model: "openrouter/model-a",
      meteredOptIn: true,
    });
    assert.equal(upgraded.model, "openrouter/model-a");

    // Archive frees a worker slot; restore enforces maxWorkers again
    const archived = store.archiveMember({
      boardId: "b-cap",
      memberName: "impl-2",
    });
    assert.equal(archived.archived, true);
    assert.equal(archived.paused, true);

    store.hireMember({ boardId: "b-cap", name: "impl-3", roleId: "implementer" });

    assert.throws(
      () => store.restoreMember({ boardId: "b-cap", memberName: "impl-2" }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "MAX_WORKERS_EXCEEDED",
    );

    store.archiveMember({ boardId: "b-cap", memberName: "impl-3" });
    const restored = store.restoreMember({
      boardId: "b-cap",
      memberName: "impl-2",
    });
    assert.equal(restored.archived, false);
    assert.equal(restored.paused, false);
  });

  it("round-trips snapshots cleanly preserving requestId idempotency and budget alert latches", () => {
    let clock = 1700000000000;
    const store = new SwarmStore({ now: () => (clock += 1000) });
    store.putRole(
      makeRole({
        roleId: "verifier",
        title: "Verifier",
        source: ROLE_SOURCE_ANVIL_STATE,
        workspaceMode: "inherit",
        budget: { allowedProviders: ["anvil"], maxTokens: 100, onLimit: "pause" },
      }),
    );
    store.createBoard({ boardId: "b-snap", goal: "Snapshot round-trip" });
    store.hireMember({ boardId: "b-snap", name: "verifier", roleId: "verifier" });
    const post1 = store.postMessage({
      boardId: "b-snap",
      from: "operator",
      body: "@verifier check commit",
      requestId: "req-snap-1",
    });
    const usage1 = store.recordUsage({
      boardId: "b-snap",
      memberName: "verifier",
      deltaTokens: 120,
    });
    assert.ok(usage1.alertPost !== null);

    const snapshotJson = JSON.stringify(store.exportSnapshot());
    const restored = SwarmStore.fromSnapshot(JSON.parse(snapshotJson), {
      now: () => (clock += 1000),
    });

    // Replaying requestId after snapshot restore returns original post
    const replayed = restored.postMessage({
      boardId: "b-snap",
      from: "operator",
      body: "@verifier check commit",
      requestId: "req-snap-1",
    });
    assert.deepEqual(replayed, post1);

    // Additional usage after snapshot restore does NOT emit duplicate budget alert
    const postsBefore = restored.getPosts("b-snap").length;
    const usage2 = restored.recordUsage({
      boardId: "b-snap",
      memberName: "verifier",
      deltaTokens: 50,
    });
    assert.equal(usage2.alertPost, null);
    assert.equal(restored.getPosts("b-snap").length, postsBefore);

    // Invalid snapshot fails closed (bad schemaVersion, missing policy, unknown key)
    assert.throws(
      () => SwarmStore.fromSnapshot({ schemaVersion: 2, policy: {}, roles: {}, boards: {} }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_SNAPSHOT",
    );
    assert.throws(
      () => SwarmStore.fromSnapshot({ schemaVersion: 1, roles: {}, boards: {} }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_SNAPSHOT",
    );
    assert.throws(
      () =>
        SwarmStore.fromSnapshot({
          ...JSON.parse(snapshotJson),
          extraField: true,
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_SNAPSHOT",
    );
  });

  it("enforces fail-closed invariants on updateMemberBudget, pause/resume archived members, and non-monotonic board posts", () => {
    const store = new SwarmStore({
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil", "openrouter"],
        meteredProviders: ["openrouter"],
        requireOptInForMetered: true,
        maxWorkers: 4,
        defaultOnLimit: "pause",
      },
    });
    store.putRole(
      makeRole({
        roleId: "implementer",
        budget: {
          allowedProviders: ["anvil", "openrouter"],
          maxTokens: 1000,
          onLimit: "pause",
        },
      }),
    );
    store.createBoard({ boardId: "b-edge" });
    store.hireMember({
      boardId: "b-edge",
      name: "impl-1",
      roleId: "implementer",
      model: "openrouter/model-a",
      meteredOptIn: true,
    });

    // Removing currently active provider from member budget fails closed without partial mutation
    assert.throws(
      () =>
        store.updateMemberBudget({
          boardId: "b-edge",
          memberName: "impl-1",
          budget: { allowedProviders: ["anvil"] },
          meteredOptIn: true,
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "ROLE_PROVIDER_NOT_ALLOWED",
    );
    assert.deepEqual(
      store.getMember("b-edge", "impl-1")?.budget.allowedProviders,
      ["anvil", "openrouter"],
    );

    // Pause/resume on archived member fails closed
    store.archiveMember({ boardId: "b-edge", memberName: "impl-1" });
    assert.throws(
      () => store.pauseMember({ boardId: "b-edge", memberName: "impl-1" }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "MEMBER_ARCHIVED",
    );
    assert.throws(
      () => store.resumeMember({ boardId: "b-edge", memberName: "impl-1" }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "MEMBER_ARCHIVED",
    );

    // Reserved broadcast name @all cannot be hired
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-edge",
          name: "all",
          roleId: "implementer",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_MEMBER_NAME",
    );

    // Non-monotonic seq or duplicate requestId rejected when creating board
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-bad-seq",
          posts: [makePost({ seq: 2, requestId: "r1" }), makePost({ seq: 2, requestId: "r2" })],
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_SNAPSHOT",
    );
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-dup-req",
          posts: [makePost({ seq: 1, requestId: "dup" }), makePost({ seq: 2, requestId: "dup" })],
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "REQUEST_ID_CONFLICT",
    );
  });

  it("F1–F8 regressions: policy/snapshot consistency, __proto__ round-trip, atomic budget alerts, non-suppressible alerts, seeded model checks, fallback lock, raw input validation, and listener isolation", () => {
    let clock = 1700000000000;
    const listenerErrors: Array<{ err: unknown; type: string }> = [];
    const store = new SwarmStore({
      now: () => (clock += 1000),
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil", "openrouter"],
        meteredProviders: ["openrouter"],
        requireOptInForMetered: true,
        maxWorkers: 3,
        defaultOnLimit: "pause",
      },
      onListenerError: (err, event) => {
        listenerErrors.push({ err, type: event.type });
      },
    });

    store.putRole(
      makeRole({
        roleId: "implementer",
        budget: {
          allowedProviders: ["anvil", "openrouter"],
          maxTokens: 100,
          onLimit: "pause",
        },
      }),
    );

    // F2: __proto__ role and board IDs survive exportSnapshot -> JSON round-trip -> fromSnapshot
    store.putRole(makeRole({ roleId: "__proto__", title: "Proto Role" }));
    store.createBoard({ boardId: "__proto__", goal: "Proto board" });
    const protoRoundTrip = SwarmStore.fromSnapshot(
      JSON.parse(JSON.stringify(store.exportSnapshot())),
    );
    assert.equal(protoRoundTrip.getRole("__proto__")?.title, "Proto Role");
    assert.equal(protoRoundTrip.getBoard("__proto__")?.goal, "Proto board");

    // F1: setPolicy rejects lowering maxWorkers below any existing board's active count
    store.createBoard({ boardId: "b-reg" });
    store.hireMember({ boardId: "b-reg", name: "impl-1", roleId: "implementer" });
    store.hireMember({
      boardId: "b-reg",
      name: "impl-2",
      roleId: "implementer",
      model: "openrouter/model-a",
      meteredOptIn: true,
      budget: {
        allowedProviders: ["anvil", "openrouter"],
        maxTokens: 100,
        onLimit: "fallback-local",
      },
    });
    assert.throws(
      () => store.updatePolicy({ maxWorkers: 1 }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "MAX_WORKERS_EXCEEDED",
    );
    assert.equal(store.getPolicy().maxWorkers, 3);

    // F1/F5: setPolicy rejects removing a provider currently used by an active member
    assert.throws(
      () => store.updatePolicy({ allowedProviders: ["anvil"] }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "PROVIDER_NOT_ALLOWED",
    );
    // Snapshot with legitimately opted-in metered member still round-trips cleanly
    const meteredRoundTrip = SwarmStore.fromSnapshot(
      JSON.parse(JSON.stringify(store.exportSnapshot())),
    );
    assert.equal(
      meteredRoundTrip.getMember("b-reg", "impl-2")?.model,
      "openrouter/model-a",
    );

    // F3: failed alert validation (at: -1) leaves tokensUsed / paused / budget completely unmutated
    assert.throws(
      () =>
        store.recordUsage({
          boardId: "b-reg",
          memberName: "impl-1",
          deltaTokens: 100,
          at: -1,
        }),
      ContractValidationError,
    );
    assert.equal(store.getMember("b-reg", "impl-1")?.tokensUsed, 0);
    assert.equal(store.getMember("b-reg", "impl-1")?.paused, false);
    assert.equal(store.getPosts("b-reg").length, 0);

    // Also test atomic rollback on updateMemberBudget when at: -1
    store.recordUsage({ boardId: "b-reg", memberName: "impl-1", deltaTokens: 60 });
    assert.throws(
      () =>
        store.updateMemberBudget({
          boardId: "b-reg",
          memberName: "impl-1",
          budget: { maxTokens: 50 },
          at: -1,
        }),
      ContractValidationError,
    );
    assert.equal(store.getMember("b-reg", "impl-1")?.budget.maxTokens, 100);
    assert.equal(store.getMember("b-reg", "impl-1")?.paused, false);

    // F4: an ordinary post using a "budget:..." requestId CANNOT suppress the required kind:"budget" alert
    store.postMessage({
      boardId: "b-reg",
      from: "operator",
      kind: "message",
      body: "ordinary post with budget-shaped requestId",
      requestId: "budget:impl-1:pause:100",
    });
    const hitF4 = store.recordUsage({
      boardId: "b-reg",
      memberName: "impl-1",
      deltaTokens: 40,
    });
    assert.equal(hitF4.limitReached, true);
    assert.equal(hitF4.member.paused, true);
    assert.ok(hitF4.alertPost !== null);
    assert.equal(hitF4.alertPost.kind, "budget");

    // F5: createBoard and fromSnapshot reject seeded active members using disallowed or unopted metered providers
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-bad-provider",
          members: [
            makeMember({
              name: "rogue-1",
              model: "other/test",
              budget: { allowedProviders: ["other"], maxTokens: 100, onLimit: "pause" },
            }),
          ],
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "PROVIDER_NOT_ALLOWED",
    );
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-unopted-metered",
          members: [
            makeMember({
              name: "metered-1",
              model: "openrouter/model-a",
              budget: { allowedProviders: ["openrouter"], maxTokens: 100, onLimit: "pause" },
            }),
          ],
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "METERED_PROVIDER_OPT_IN_REQUIRED",
    );
    assert.throws(
      () =>
        SwarmStore.fromSnapshot({
          schemaVersion: 1,
          policy: createDefaultPolicyConfig(),
          roles: {},
          boards: {
            "b-snap-bad": {
              goal: "",
              status: "active",
              members: [
                makeMember({
                  name: "rogue-2",
                  model: "other/test",
                  budget: { allowedProviders: ["other"], maxTokens: 100, onLimit: "pause" },
                }),
              ],
              posts: [],
            },
          },
        }),
      (err: unknown) =>
        err instanceof PolicyViolationError &&
        err.code === "PROVIDER_NOT_ALLOWED",
    );

    // F6: setMemberModel refuses to leave fallback-local while tokensUsed >= effectiveLimit
    const hitFallback = store.recordUsage({
      boardId: "b-reg",
      memberName: "impl-2",
      deltaTokens: 100,
    });
    assert.equal(hitFallback.member.fallbackActive, true);
    assert.equal(hitFallback.member.model, "anvil/llm.primary");

    assert.throws(
      () =>
        store.setMemberModel({
          boardId: "b-reg",
          memberName: "impl-2",
          model: "anvil/llm.secondary",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "BUDGET_EXCEEDED",
    );
    assert.equal(store.getMember("b-reg", "impl-2")?.fallbackActive, true);
    assert.equal(store.getMember("b-reg", "impl-2")?.model, "anvil/llm.primary");

    // After increasing budget above tokensUsed, switching model succeeds and clears fallbackActive
    store.updateMemberBudget({
      boardId: "b-reg",
      memberName: "impl-2",
      budget: { maxTokens: 500 },
    });
    const switched = store.setMemberModel({
      boardId: "b-reg",
      memberName: "impl-2",
      model: "anvil/llm.secondary",
    });
    assert.equal(switched.model, "anvil/llm.secondary");
    assert.equal(switched.fallbackActive, false);

    // F7: createBoard validates raw nested records BEFORE cloning (rejects string mentions & unknown properties)
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-malformed-post",
          posts: [
            {
              ...makePost(),
              mentions: "abc" as unknown as string[],
            },
          ],
        }),
      ContractValidationError,
    );
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-extra-prop",
          members: [
            {
              ...makeMember(),
              unexpectedProp: true,
            } as unknown as SwarmMember,
          ],
        }),
      ContractValidationError,
    );
    assert.throws(
      () =>
        store.createBoard({
          boardId: "b-extra-link",
          stateLink: {
            ...makeStateLink(),
            extra: 1,
          } as unknown as AnvilStateLink,
        }),
      ContractValidationError,
    );

    // F8: throwing subscriber is isolated so remaining listeners run and recordUsage returns committed result
    const observedByHealthy: string[] = [];
    store.subscribe(() => {
      throw new Error("boom-subscriber");
    });
    store.subscribe((ev) => {
      observedByHealthy.push(ev.type);
    });

    const usageAfterThrow = store.recordUsage({
      boardId: "b-reg",
      memberName: "impl-2",
      deltaTokens: 25,
    });
    assert.equal(usageAfterThrow.member.tokensUsed, 125);
    assert.ok(observedByHealthy.includes("member.updated"));
    assert.ok(listenerErrors.some((e) => e.type === "member.updated"));
  });

  it("F11–F13 regressions: defaultModel rotation migrates fallback members, setMemberModel below limit clears fallbackActive, and async listener rejections are isolated", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);

    try {
      const asyncErrors: Array<{ message: string; type: string }> = [];
      const store = new SwarmStore({
        policy: {
          defaultModel: "anvil/llm.primary",
          allowedProviders: ["anvil", "local-alt", "openrouter"],
          meteredProviders: ["openrouter"],
          requireOptInForMetered: true,
          maxWorkers: 4,
          defaultOnLimit: "fallback-local",
        },
        onListenerError: async (err, event) => {
          asyncErrors.push({
            message: err instanceof Error ? err.message : String(err),
            type: event.type,
          });
          // Rejecting from onListenerError must also never escape as unhandledRejection
          throw new Error("nested-error-handler-rejection");
        },
      });

      store.putRole(
        makeRole({
          roleId: "metered-worker",
          budget: {
            allowedProviders: ["openrouter"],
            maxTokens: 100,
            onLimit: "fallback-local",
          },
        }),
      );
      store.putRole(
        makeRole({
          roleId: "local-worker",
          budget: {
            allowedProviders: ["anvil", "local-alt"],
            maxTokens: 100,
            onLimit: "fallback-local",
          },
        }),
      );
      store.createBoard({ boardId: "b-r2" });

      // Member whose role budget ONLY allows "openrouter" falls back to "anvil/llm.primary"
      store.hireMember({
        boardId: "b-r2",
        name: "fb-1",
        roleId: "metered-worker",
        model: "openrouter/model-a",
        meteredOptIn: true,
      });
      const hit1 = store.recordUsage({
        boardId: "b-r2",
        memberName: "fb-1",
        deltaTokens: 100,
      });
      assert.equal(hit1.member.fallbackActive, true);
      assert.equal(hit1.member.model, "anvil/llm.primary");

      // F11: rotating defaultModel migrates existing fallback member atomically even when
      // role budget omits the fallback provider, and round-trips through snapshot cleanly
      store.updatePolicy({ defaultModel: "local-alt/llm.v2" });
      assert.equal(store.getMember("b-r2", "fb-1")?.model, "local-alt/llm.v2");
      assert.equal(store.getMember("b-r2", "fb-1")?.fallbackActive, true);

      const roundTripped = SwarmStore.fromSnapshot(
        JSON.parse(JSON.stringify(store.exportSnapshot())),
      );
      assert.equal(
        roundTripped.getMember("b-r2", "fb-1")?.model,
        "local-alt/llm.v2",
      );
      assert.equal(roundTripped.getMember("b-r2", "fb-1")?.fallbackActive, true);

      // F12: after raising budget above tokensUsed, explicitly selecting defaultModel clears fallbackActive
      store.hireMember({
        boardId: "b-r2",
        name: "fb-2",
        roleId: "local-worker",
        model: "anvil/llm.secondary",
      });
      store.recordUsage({ boardId: "b-r2", memberName: "fb-2", deltaTokens: 100 });
      assert.equal(store.getMember("b-r2", "fb-2")?.fallbackActive, true);
      assert.equal(store.getMember("b-r2", "fb-2")?.model, "local-alt/llm.v2");

      store.updateMemberBudget({
        boardId: "b-r2",
        memberName: "fb-2",
        budget: { maxTokens: 500 },
      });
      const cleared = store.setMemberModel({
        boardId: "b-r2",
        memberName: "fb-2",
        model: "local-alt/llm.v2",
      });
      assert.equal(cleared.model, "local-alt/llm.v2");
      assert.equal(cleared.fallbackActive, false);

      // And for fb-1 (whose budget omits local-alt), raising budget and explicitly selecting
      // defaultModel rejects with ROLE_PROVIDER_NOT_ALLOWED instead of keeping the fallback exemption
      store.updateMemberBudget({
        boardId: "b-r2",
        memberName: "fb-1",
        budget: { maxTokens: 500 },
      });
      assert.throws(
        () =>
          store.setMemberModel({
            boardId: "b-r2",
            memberName: "fb-1",
            model: "local-alt/llm.v2",
          }),
        (err: unknown) =>
          err instanceof PolicyViolationError &&
          err.code === "ROLE_PROVIDER_NOT_ALLOWED",
      );

      // F13: async listener returning rejected Promise is caught and routed to onListenerError
      const observedAfterAsync: string[] = [];
      store.subscribe(async () => {
        throw new Error("async-listener-boom");
      });
      store.subscribe((ev) => {
        observedAfterAsync.push(ev.type);
      });

      const post = store.postMessage({
        boardId: "b-r2",
        from: "operator",
        body: "@fb-2 check status",
      });
      assert.equal(post.seq, store.getPosts("b-r2").at(-1)?.seq);
      assert.ok(observedAfterAsync.includes("board.post"));

      // Flush microtask + macrotask queues so any unhandledRejection would surface
      await new Promise((resolveTick) => setTimeout(resolveTick, 10));
      assert.equal(unhandled.length, 0);
      assert.ok(
        asyncErrors.some(
          (e) => e.message === "async-listener-boom" && e.type === "board.post",
        ),
      );
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("T801: accepts 64-char BoardPost.from usernames and rejects 65-char senders", () => {
    const store = new SwarmStore();
    store.createBoard({ boardId: "b-from-64", goal: "64-char username parity" });

    const maxUsername = `user-${"a".repeat(59)}`;
    assert.equal(maxUsername.length, 64);
    const posted = store.postMessage({
      boardId: "b-from-64",
      from: maxUsername,
      body: "hello from 64-char username",
    });
    assert.equal(posted.from, maxUsername);
    assert.equal(posted.seq, 1);

    const tooLong = `user-${"a".repeat(60)}`;
    assert.equal(tooLong.length, 65);
    assert.throws(
      () =>
        store.postMessage({
          boardId: "b-from-64",
          from: tooLong,
          body: "should fail closed",
        }),
      ContractValidationError,
    );
  });

  it("T801: enforces idempotent hireMember via hiresByRequestId with payload conflict checks and snapshot persistence", () => {
    let clock = 1700000000000;
    const events: SwarmStoreEvent[] = [];
    const store = new SwarmStore({
      now: () => (clock += 1000),
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil"],
        meteredProviders: [],
        requireOptInForMetered: true,
        maxWorkers: 1,
        defaultOnLimit: "pause",
      },
    });
    store.subscribe((ev) => events.push(ev));
    store.putRole(makeRole({ roleId: "implementer" }));
    store.putRole(makeRole({ roleId: "verifier", workspaceMode: "inherit" }));
    store.createBoard({ boardId: "b-hire-idemp" });

    // Invalid requestId fails closed.
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-hire-idemp",
          name: "impl-1",
          roleId: "implementer",
          requestId: "",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_ID",
    );
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-hire-idemp",
          name: "impl-1",
          roleId: "implementer",
          requestId: "r".repeat(129),
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_ID",
    );

    // Failed hire (unknown role) must NOT poison requestId.
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-hire-idemp",
          name: "impl-1",
          roleId: "missing-role",
          requestId: "hire-req-1",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "ROLE_NOT_FOUND",
    );

    const hired = store.hireMember({
      boardId: "b-hire-idemp",
      name: "impl-1",
      roleId: "implementer",
      conversation: "conv-impl-1",
      workspaceMode: "branch",
      budget: { maxTokens: 50000, onLimit: "pause" },
      requestId: "hire-req-1",
    });
    assert.equal(hired.name, "impl-1");
    assert.equal(store.listMembers("b-hire-idemp").length, 1);

    // Exact retry succeeds idempotently even though maxWorkers=1 is full and clock advanced,
    // without emitting a duplicate member.updated event.
    const eventsBeforeRetry = events.length;
    const retried = store.hireMember({
      boardId: "b-hire-idemp",
      name: "impl-1",
      roleId: "implementer",
      conversation: "conv-impl-1",
      workspaceMode: "branch",
      budget: { onLimit: "pause", maxTokens: 50000 },
      requestId: "hire-req-1",
    });
    assert.deepEqual(retried, hired);
    assert.equal(store.listMembers("b-hire-idemp").length, 1);
    assert.equal(events.length, eventsBeforeRetry);

    // Mismatched payloads reusing same requestId fail closed with REQUEST_ID_CONFLICT.
    const conflictingPayloads = [
      { name: "impl-2", roleId: "implementer", conversation: "conv-impl-1", workspaceMode: "branch" as const, budget: { maxTokens: 50000, onLimit: "pause" as const } },
      { name: "impl-1", roleId: "verifier", conversation: "conv-impl-1", workspaceMode: "branch" as const, budget: { maxTokens: 50000, onLimit: "pause" as const } },
      { name: "impl-1", roleId: "implementer", conversation: "conv-impl-1", workspaceMode: "share" as const, budget: { maxTokens: 50000, onLimit: "pause" as const } },
      { name: "impl-1", roleId: "implementer", conversation: "conv-impl-1", workspaceMode: "branch" as const, budget: { maxTokens: 99999, onLimit: "pause" as const } },
      { name: "impl-1", roleId: "implementer", conversation: "conv-other", workspaceMode: "branch" as const, budget: { maxTokens: 50000, onLimit: "pause" as const } },
      { name: "impl-1", roleId: "implementer", conversation: "conv-impl-1", workspaceMode: "branch" as const, model: "anvil/llm.secondary", budget: { maxTokens: 50000, onLimit: "pause" as const } },
    ];
    for (const conflict of conflictingPayloads) {
      assert.throws(
        () =>
          store.hireMember({
            boardId: "b-hire-idemp",
            ...conflict,
            requestId: "hire-req-1",
          }),
        (err: unknown) =>
          err instanceof SwarmStoreError && err.code === "REQUEST_ID_CONFLICT",
      );
    }

    // Different requestId for an already-existing member name still fails with MEMBER_ALREADY_EXISTS.
    assert.throws(
      () =>
        store.hireMember({
          boardId: "b-hire-idemp",
          name: "impl-1",
          roleId: "implementer",
          requestId: "hire-req-other",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "MEMBER_ALREADY_EXISTS",
    );

    // Snapshot round-trip preserves hiresByRequestId idempotency and conflict detection.
    const snapshot = JSON.parse(JSON.stringify(store.exportSnapshot()));
    const restored = SwarmStore.fromSnapshot(snapshot, {
      now: () => (clock += 1000),
    });
    const retriedAfterRestore = restored.hireMember({
      boardId: "b-hire-idemp",
      name: "impl-1",
      roleId: "implementer",
      conversation: "conv-impl-1",
      workspaceMode: "branch",
      budget: { maxTokens: 50000, onLimit: "pause" },
      requestId: "hire-req-1",
    });
    assert.deepEqual(retriedAfterRestore, hired);
    assert.throws(
      () =>
        restored.hireMember({
          boardId: "b-hire-idemp",
          name: "impl-2",
          roleId: "implementer",
          requestId: "hire-req-1",
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "REQUEST_ID_CONFLICT",
    );

    // Corrupted snapshot hiresByRequestId referencing unknown member fails closed.
    assert.throws(
      () =>
        SwarmStore.fromSnapshot({
          ...snapshot,
          hiresByRequestId: {
            "b-hire-idemp": {
              "bad-req": { memberName: "ghost", payloadKey: "{}" },
            },
          },
        }),
      (err: unknown) =>
        err instanceof SwarmStoreError && err.code === "INVALID_SNAPSHOT",
    );
  });

  it("T801: provides O(M) getBoardSummary/listBoardSummaries and binary-searched getPosts without full post clones", () => {
    let clock = 1700000000000;
    const store = new SwarmStore({ now: () => (clock += 1000) });
    store.putRole(makeRole({ roleId: "implementer" }));
    store.createBoard({
      boardId: "b-summary-empty",
      goal: "Empty board",
      stateLink: makeStateLink(),
    });

    assert.equal(store.getBoardSummary("missing-board"), undefined);

    const emptySummary = store.getBoardSummary("b-summary-empty");
    assert.ok(emptySummary !== undefined);
    assert.equal(emptySummary.boardId, "b-summary-empty");
    assert.equal(emptySummary.goal, "Empty board");
    assert.equal(emptySummary.status, "active");
    assert.equal(emptySummary.postCount, 0);
    assert.equal(emptySummary.lastSeq, 0);
    assert.equal(emptySummary.lastPostAt, null);
    assert.equal(emptySummary.lastPost, null);
    assert.equal(emptySummary.stateLink?.prdId, "PRD-bench-state-and-swarm");

    store.createBoard({ boardId: "b-summary-full", goal: "Large board" });
    store.hireMember({
      boardId: "b-summary-full",
      name: "impl-1",
      roleId: "implementer",
    });
    for (let i = 1; i <= 50; i += 1) {
      store.postMessage({
        boardId: "b-summary-full",
        from: "operator",
        body: `post number ${i}`,
      });
    }

    const summary = store.getBoardSummary("b-summary-full");
    assert.ok(summary !== undefined);
    assert.equal(summary.postCount, 50);
    assert.equal(summary.lastSeq, 50);
    assert.equal(summary.lastPost?.seq, 50);
    assert.equal(summary.lastPostAt, summary.lastPost?.at);
    assert.equal(summary.members.length, 1);

    // Returned summary is defensively cloned.
    summary.members[0].tokensUsed = 999999;
    assert.equal(store.getMember("b-summary-full", "impl-1")?.tokensUsed, 0);

    // listBoardSummaries returns sorted summaries.
    assert.deepEqual(
      store.listBoardSummaries().map((s) => s.boardId),
      ["b-summary-empty", "b-summary-full"],
    );

    // Binary-searched getPosts edge cases.
    assert.deepEqual(
      store.getPosts("b-summary-full", { sinceSeq: 48 }).map((p) => p.seq),
      [49, 50],
    );
    assert.deepEqual(
      store.getPosts("b-summary-full", { sinceSeq: 45, limit: 2 }).map((p) => p.seq),
      [46, 47],
    );
    assert.deepEqual(
      store.getPosts("b-summary-full", { sinceSeq: 50 }),
      [],
    );
    assert.deepEqual(
      store.getPosts("b-summary-full", { sinceSeq: Number.NaN }),
      [],
    );
  });

  it("T801: clears per-member budget alert latches when !limitReached so re-lowering maxTokens emits a fresh budget alert", () => {
    let clock = 1700000000000;
    const store = new SwarmStore({ now: () => (clock += 1000) });
    store.putRole(
      makeRole({
        roleId: "implementer",
        budget: {
          allowedProviders: ["anvil"],
          maxTokens: 200000,
          onLimit: "pause",
        },
      }),
    );
    store.createBoard({ boardId: "b-latch-reset", goal: "Latch reset test" });
    store.hireMember({
      boardId: "b-latch-reset",
      name: "impl-1",
      roleId: "implementer",
    });
    store.hireMember({
      boardId: "b-latch-reset",
      name: "impl-2",
      roleId: "implementer",
    });

    // Both impl-1 and impl-2 reach 200000 and emit their initial budget alerts.
    const hit1 = store.recordUsage({
      boardId: "b-latch-reset",
      memberName: "impl-1",
      deltaTokens: 250000,
    });
    assert.ok(hit1.alertPost !== null);
    assert.equal(hit1.alertPost.kind, "budget");

    const hit2 = store.recordUsage({
      boardId: "b-latch-reset",
      memberName: "impl-2",
      deltaTokens: 250000,
    });
    assert.ok(hit2.alertPost !== null);

    // Raise impl-1 maxTokens from 200000 -> 400000 (!limitReached clears impl-1 latch only).
    store.updateMemberBudget({
      boardId: "b-latch-reset",
      memberName: "impl-1",
      budget: { maxTokens: 400000 },
    });
    store.resumeMember({ boardId: "b-latch-reset", memberName: "impl-1" });

    // impl-2's latch must remain intact (no duplicate alert for impl-2).
    const impl2Repeat = store.recordUsage({
      boardId: "b-latch-reset",
      memberName: "impl-2",
      deltaTokens: 1000,
    });
    assert.equal(impl2Repeat.alertPost, null);

    // Lower impl-1 maxTokens back to 200000 while tokensUsed (250000) >= 200000 -> MUST emit fresh alert!
    const postsBeforeLower = store.getPosts("b-latch-reset").length;
    const relowered = store.updateMemberBudget({
      boardId: "b-latch-reset",
      memberName: "impl-1",
      budget: { maxTokens: 200000 },
    });
    assert.equal(relowered.paused, true);
    const postsAfterLower = store.getPosts("b-latch-reset");
    assert.equal(postsAfterLower.length, postsBeforeLower + 1);
    assert.equal(postsAfterLower.at(-1)?.kind, "budget");
    assert.ok(postsAfterLower.at(-1)?.body.includes("@impl-1"));

    // Once re-latched at 200000, further usage does not emit another duplicate alert.
    const afterRelatch = store.recordUsage({
      boardId: "b-latch-reset",
      memberName: "impl-1",
      deltaTokens: 500,
    });
    assert.equal(afterRelatch.alertPost, null);

    // Also verify policy.defaultMaxTokens raise -> lower clears latch for inheriting member (maxTokens: 0).
    store.hireMember({
      boardId: "b-latch-reset",
      name: "impl-3",
      roleId: "implementer",
      budget: { maxTokens: 0, onLimit: "fallback-local" },
    });
    const hit3 = store.recordUsage({
      boardId: "b-latch-reset",
      memberName: "impl-3",
      deltaTokens: 210000,
    });
    assert.ok(hit3.alertPost !== null);
    assert.equal(hit3.actionApplied, "fallback-local");

    store.updatePolicy({ defaultMaxTokens: 400000 });
    store.updatePolicy({ defaultMaxTokens: 200000 });
    const freshAfterPolicy = store.recordUsage({
      boardId: "b-latch-reset",
      memberName: "impl-3",
      deltaTokens: 100,
    });
    assert.ok(freshAfterPolicy.alertPost !== null);
    assert.equal(freshAfterPolicy.alertPost.kind, "budget");
  });
});
