import assert from "node:assert/strict";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  ROLE_SOURCE_ANVIL_STATE,
  assertSwarmMember,
} from "./contract.ts";
import type { RoleSpec, SwarmBoard } from "./contract.ts";
import {
  REDACTED_VALUE,
  ReplayError,
  exportBoardReplay,
  exportBoardReplayFromStore,
  parseBoardJsonl,
  scrubSecretsFromText,
  scrubSecretsFromValue,
  writeBoardReplay,
} from "./replay.ts";
import { SwarmStore } from "./server.ts";
import {
  LOOP_GUARD_ALERT_PREFIX,
  STALL_ALERT_PREFIX,
  SwarmStallMonitor,
  SwarmWakeCarrier,
  WakeCarrierError,
  assertBoardOnlyDelivery,
  buildWakeDedupeKey,
  createSwarmStallMonitor,
  createSwarmWakeCarrier,
} from "./wake.ts";
import type {
  LoopGuardTrippedEvent,
  MonitorScheduler,
  MonitorWakeEvent,
  WakeEvent,
} from "./wake.ts";

class FakeClockAndScheduler implements MonitorScheduler {
  nowMs: number;
  #nextHandle = 1;
  #timers = new Map<
    number,
    { callback: () => void; intervalMs: number; nextRunAt: number }
  >();

  constructor(startMs = 1_700_000_000_000) {
    this.nowMs = startMs;
  }

  readonly now = (): number => this.nowMs;

  setInterval(callback: () => void, intervalMs: number): number {
    const id = this.#nextHandle;
    this.#nextHandle += 1;
    this.#timers.set(id, {
      callback,
      intervalMs,
      nextRunAt: this.nowMs + intervalMs,
    });
    return id;
  }

  clearInterval(handle: unknown): void {
    if (typeof handle === "number") {
      this.#timers.delete(handle);
    }
  }

  activeTimerIntervals(): number[] {
    return [...this.#timers.values()].map((t) => t.intervalMs);
  }

  advanceMs(deltaMs: number): void {
    const target = this.nowMs + deltaMs;
    while (true) {
      let earliestId: number | null = null;
      let earliestAt = Infinity;
      for (const [id, timer] of this.#timers.entries()) {
        if (timer.nextRunAt <= target && timer.nextRunAt < earliestAt) {
          earliestAt = timer.nextRunAt;
          earliestId = id;
        }
      }
      if (earliestId === null) {
        break;
      }
      const timer = this.#timers.get(earliestId);
      if (!timer) {
        continue;
      }
      this.nowMs = timer.nextRunAt;
      timer.nextRunAt += timer.intervalMs;
      timer.callback();
    }
    this.nowMs = target;
  }
}

function makeRole(
  roleId: string,
  overrides: Partial<RoleSpec> = {},
): RoleSpec {
  return {
    roleId,
    title: overrides.title ?? `Role ${roleId}`,
    source: overrides.source ?? ROLE_SOURCE_ANVIL_STATE,
    instructions: overrides.instructions ?? `Instructions for ${roleId}.`,
    tools: overrides.tools ?? ["read_file", "anvil_status"],
    workspaceMode: overrides.workspaceMode ?? "inherit",
    model: overrides.model ?? "anvil/llm.primary",
    budget: overrides.budget ?? {
      allowedProviders: ["anvil"],
      maxTokens: 200_000,
      onLimit: "pause",
    },
    wakeOn: overrides.wakeOn ?? ["@mention"],
    memoryScope: overrides.memoryScope ?? "swarm",
  };
}

function setupStoreWithMembers(clock: FakeClockAndScheduler): SwarmStore {
  const store = new SwarmStore({
    now: clock.now,
    roles: [
      makeRole("implementer", { workspaceMode: "branch" }),
      makeRole("verifier", { workspaceMode: "inherit" }),
      makeRole("monitor", { workspaceMode: "inherit" }),
    ],
  });

  store.createBoard({
    boardId: "board-main",
    goal: "Coordinate T405 swarm delivery",
  });

  store.hireMember({
    boardId: "board-main",
    name: "impl-1",
    roleId: "implementer",
    conversation: "conv-impl-1",
    joinedAt: clock.nowMs,
  });
  store.hireMember({
    boardId: "board-main",
    name: "verifier",
    roleId: "verifier",
    conversation: "conv-verifier",
    joinedAt: clock.nowMs,
  });
  store.hireMember({
    boardId: "board-main",
    name: "monitor",
    roleId: "monitor",
    conversation: "conv-monitor",
    joinedAt: clock.nowMs,
  });

  return store;
}

describe("wake.ts — durable @mention carrier, dedupe, DM rejection, stall monitor, and loop guard", () => {
  it("dispatches @verifier and @all only to active non-paused, non-archived members and skips self-posts", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);

    // Add a fourth member and pause/archive test states.
    store.hireMember({
      boardId: "board-main",
      name: "impl-2",
      roleId: "implementer",
      conversation: "conv-impl-2",
      joinedAt: clock.nowMs,
    });
    store.pauseMember({ boardId: "board-main", memberName: "impl-2" });

    // Archive an extra member (slot reclaimed so hire/archive works cleanly).
    store.archiveMember({ boardId: "board-main", memberName: "impl-2" });
    store.hireMember({
      boardId: "board-main",
      name: "impl-3",
      roleId: "implementer",
      conversation: "conv-impl-3",
      joinedAt: clock.nowMs,
    });
    store.pauseMember({ boardId: "board-main", memberName: "impl-3" });

    const wakes: WakeEvent[] = [];
    const carrier = createSwarmWakeCarrier({
      store,
      now: clock.now,
      onWake: (ev) => {
        wakes.push(ev);
      },
    });

    // Direct @verifier mention from impl-1
    const post1 = store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: "@verifier please verify commit abc1234",
      requestId: "req-1",
    });
    assert.equal(wakes.length, 1);
    assert.equal(wakes[0].memberName, "verifier");
    assert.equal(wakes[0].conversationId, "conv-verifier");
    assert.equal(wakes[0].reason, "mention");
    assert.equal(wakes[0].seq, post1.seq);

    // Self-mention by impl-1 should not wake impl-1
    store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: "@impl-1 note to self",
      requestId: "req-2",
    });
    assert.equal(wakes.length, 1);

    // @all from impl-1 should wake only active non-paused, non-archived others (monitor, verifier)
    store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: "@all milestone ready for review",
      requestId: "req-3",
    });
    const broadcastTargets = wakes
      .slice(1)
      .map((w) => ({ name: w.memberName, reason: w.reason }));
    assert.deepEqual(broadcastTargets, [
      { name: "monitor", reason: "broadcast" },
      { name: "verifier", reason: "broadcast" },
    ]);

    carrier.stop();
  });

  it("enforces (boardId, memberName, seq) idempotent dedupe across crash-replays", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);

    const firstRunWakes: WakeEvent[] = [];
    const carrier1 = new SwarmWakeCarrier({
      store,
      now: clock.now,
      onWake: (ev) => {
        firstRunWakes.push(ev);
      },
    });

    const post1 = store.postMessage({
      boardId: "board-main",
      from: "coordinator",
      body: "@verifier check proof",
      requestId: "req-dedupe-1",
    });
    assert.equal(firstRunWakes.length, 1);
    assert.equal(
      carrier1.hasDelivered("board-main", "verifier", post1.seq),
      true,
    );

    // Replaying the board in the same carrier must not double-wake.
    const replayResults = carrier1.replayBoard("board-main");
    assert.equal(replayResults.length, 1);
    assert.equal(replayResults[0].dispatched.length, 0);
    assert.deepEqual(replayResults[0].skippedDuplicates, ["verifier"]);
    assert.equal(firstRunWakes.length, 1);

    // Simulate process restart: restore delivered keys into a new carrier.
    const persistedKeys = carrier1.exportDeliveredKeys();
    assert.deepEqual(persistedKeys, [
      buildWakeDedupeKey("board-main", "verifier", post1.seq),
    ]);
    carrier1.stop();

    const secondRunWakes: WakeEvent[] = [];
    const carrier2 = new SwarmWakeCarrier({
      store,
      now: clock.now,
      initialDeliveredKeys: persistedKeys,
      onWake: (ev) => {
        secondRunWakes.push(ev);
      },
    });

    // Replay after crash must skip already-delivered (board-main, verifier, 1).
    carrier2.replayBoard("board-main");
    assert.equal(secondRunWakes.length, 0);

    // New post with seq 2 dispatches normally.
    store.postMessage({
      boardId: "board-main",
      from: "coordinator",
      body: "@verifier check follow-up commit",
      requestId: "req-dedupe-2",
    });
    assert.equal(secondRunWakes.length, 1);
    assert.equal(secondRunWakes[0].seq, 2);

    carrier2.stop();
  });

  it("rejects direct peer-to-peer DMs and non-board channels fail-closed", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    const carrier = createSwarmWakeCarrier({ store, now: clock.now });

    assert.throws(
      () =>
        carrier.sendDirectMessage({
          from: "impl-1",
          to: "verifier",
          body: "side-channel dm",
        }),
      (err: unknown) =>
        err instanceof WakeCarrierError && err.code === "DIRECT_DM_FORBIDDEN",
    );

    assert.throws(
      () =>
        carrier.send({
          from: "impl-1",
          to: "verifier",
          body: "side-channel send",
        }),
      (err: unknown) =>
        err instanceof WakeCarrierError && err.code === "DIRECT_DM_FORBIDDEN",
    );

    assert.throws(
      () => assertBoardOnlyDelivery("direct"),
      (err: unknown) =>
        err instanceof WakeCarrierError && err.code === "DIRECT_DM_FORBIDDEN",
    );
    assert.doesNotThrow(() => assertBoardOnlyDelivery("board"));

    carrier.stop();
  });

  it("runs deterministic 300s stall monitor, wakes immediately on budget/stall alerts, and enforces ping-pong loop guard", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);

    const carrierWakes: WakeEvent[] = [];
    const loopTrips: LoopGuardTrippedEvent[] = [];
    const carrier = createSwarmWakeCarrier({
      store,
      now: clock.now,
      loopGuard: {
        maxMutualExchanges: 4,
        windowMs: 60_000,
        postAlertOnTrip: true,
      },
      onWake: (ev) => {
        carrierWakes.push(ev);
      },
      onLoopGuardTripped: (ev) => {
        loopTrips.push(ev);
      },
    });

    const monitorWakes: MonitorWakeEvent[] = [];
    const monitor = createSwarmStallMonitor({
      store,
      now: clock.now,
      scheduler: clock,
      onMonitorWake: (ev) => {
        monitorWakes.push(ev);
      },
    });

    assert.equal(monitor.intervalSeconds, 300);
    monitor.start();
    assert.deepEqual(clock.activeTimerIntervals(), [300_000]);

    // Advance 299s: not stalled yet.
    clock.advanceMs(299_000);
    assert.equal(monitorWakes.length, 0);

    // Advance remaining 1s (total 300s): periodic timer fires, posts stall alert,
    // wakes monitor immediately via both SwarmStallMonitor and SwarmWakeCarrier.
    clock.advanceMs(1_000);
    assert.equal(monitorWakes.length, 1);
    assert.equal(monitorWakes[0].reason, "stall_alert");
    assert.ok(monitorWakes[0].alertPost?.body.includes(STALL_ALERT_PREFIX));
    assert.equal(
      carrierWakes.some(
        (w) => w.memberName === "monitor" && w.reason === "stall_alert",
      ),
      true,
    );

    // Updating policy.monitorIntervalSeconds reschedules the timer deterministically.
    store.updatePolicy({ monitorIntervalSeconds: 120 });
    assert.equal(monitor.intervalSeconds, 120);
    assert.deepEqual(clock.activeTimerIntervals(), [120_000]);

    // Ping-pong loop guard: 4 mutual exchanges allowed, 5th suppressed + alert posted.
    const beforeLoopWakes = carrierWakes.length;
    store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: "@verifier round 1",
    });
    clock.advanceMs(5_000);
    store.postMessage({
      boardId: "board-main",
      from: "verifier",
      body: "@impl-1 round 2",
    });
    clock.advanceMs(5_000);
    store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: "@verifier round 3",
    });
    clock.advanceMs(5_000);
    store.postMessage({
      boardId: "board-main",
      from: "verifier",
      body: "@impl-1 round 4",
    });
    assert.equal(loopTrips.length, 0);
    assert.equal(carrierWakes.length - beforeLoopWakes, 4);

    // 5th rapid exchange within 60s trips the loop guard and wakes @monitor.
    clock.advanceMs(5_000);
    store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: "@verifier round 5 (should be suppressed)",
    });
    assert.equal(loopTrips.length, 1);
    assert.equal(loopTrips[0].from, "impl-1");
    assert.equal(loopTrips[0].target, "verifier");
    assert.ok(loopTrips[0].alertPost?.body.includes(LOOP_GUARD_ALERT_PREFIX));
    assert.equal(
      carrierWakes.some(
        (w) =>
          w.memberName === "verifier" &&
          w.post.body.includes("round 5"),
      ),
      false,
    );
    assert.equal(
      monitorWakes.some(
        (w) =>
          w.reason === "stall_alert" &&
          w.triggerPost?.body.includes(LOOP_GUARD_ALERT_PREFIX),
      ),
      true,
    );

    // Immediate budget alert wakeup when impl-1 hits maxTokens (200000).
    const beforeBudgetMonitorCount = monitorWakes.length;
    store.recordUsage({
      boardId: "board-main",
      memberName: "impl-1",
      deltaTokens: 200_000,
    });
    assert.equal(monitorWakes.length, beforeBudgetMonitorCount + 1);
    assert.equal(monitorWakes.at(-1)?.reason, "budget_alert");
    assert.equal(
      carrierWakes.some(
        (w) => w.memberName === "monitor" && w.reason === "budget_alert",
      ),
      true,
    );
    // impl-1 was paused on limit so it must not be woken by its own budget pause alert.
    assert.equal(
      carrierWakes.some(
        (w) => w.memberName === "impl-1" && w.reason === "budget_alert",
      ),
      false,
    );

    monitor.stop();
    carrier.stop();
  });
});

describe("replay.ts — deterministic board.jsonl, members.json, and secret scrubbing", () => {
  it("exports strictly ordered board.jsonl and members.json with exact budget/role metadata and scrubs secrets", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);

    // Record usage and state transitions to verify metadata preservation.
    store.recordUsage({
      boardId: "board-main",
      memberName: "verifier",
      deltaTokens: 12_345,
    });
    store.updateMemberBudget({
      boardId: "board-main",
      memberName: "impl-1",
      budget: { maxTokens: 1000, onLimit: "fallback-local" },
    });
    store.recordUsage({
      boardId: "board-main",
      memberName: "impl-1",
      deltaTokens: 1200,
    });

    // Post containing multiple secret patterns (all synthetic test values).
    const pemBlock = [
      "-----BEGIN PRIVATE KEY-----",
      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestkeydata",
      "-----END PRIVATE KEY-----",
    ].join("\n");

    store.postMessage({
      boardId: "board-main",
      from: "impl-1",
      body: [
        "@verifier debug dump:",
        "Authorization: Bearer synthetic_bearer_token_9876543210",
        "key=sk-proj-syntheticTestKey1234567890abcd",
        "gh=ghp_SyntheticTokenValue1234567890",
        'json={"apiKey": "super-secret-val", "tokensUsed": 1200}',
        "password=not-a-real-password",
        pemBlock,
      ].join("\n"),
      requestId: "req-secret-1",
    });

    const bundle = exportBoardReplayFromStore(store, "board-main");
    assert.ok(bundle.redactionCount >= 6);

    // Verify board.jsonl strictly ascending seq and zero leaked secrets.
    const parsedPosts = parseBoardJsonl(bundle.boardJsonl);
    assert.equal(parsedPosts.length, 2); // seq 1 budget alert + seq 2 debug post
    assert.deepEqual(
      parsedPosts.map((p) => p.seq),
      [1, 2],
    );
    assert.ok(!bundle.boardJsonl.includes("synthetic_bearer_token_9876543210"));
    assert.ok(!bundle.boardJsonl.includes("sk-proj-syntheticTestKey1234567890abcd"));
    assert.ok(!bundle.boardJsonl.includes("ghp_SyntheticTokenValue1234567890"));
    assert.ok(!bundle.boardJsonl.includes("super-secret-val"));
    assert.ok(!bundle.boardJsonl.includes("not-a-real-password"));
    assert.ok(!bundle.boardJsonl.includes("BEGIN PRIVATE KEY"));
    assert.ok(bundle.boardJsonl.includes(REDACTED_VALUE));
    // Safe numeric token counters must remain intact.
    assert.ok(parsedPosts[1].body.includes('"tokensUsed": 1200'));

    // Verify members.json deterministic code-point sorting and full metadata.
    const parsedMembers = JSON.parse(bundle.membersJson) as unknown[];
    assert.equal(parsedMembers.length, 3);
    const validatedMembers = parsedMembers.map((m) => assertSwarmMember(m));
    assert.deepEqual(
      validatedMembers.map((m) => m.name),
      ["impl-1", "monitor", "verifier"],
    );

    const impl1 = validatedMembers[0];
    assert.equal(impl1.tokensUsed, 1200);
    assert.equal(impl1.budget.maxTokens, 1000);
    assert.equal(impl1.budget.onLimit, "fallback-local");
    assert.equal(impl1.paused, false);
    assert.equal(impl1.fallbackActive, true);
    assert.equal(impl1.roleSource, ROLE_SOURCE_ANVIL_STATE);
    assert.equal(impl1.workspaceMode, "branch");
    assert.equal(impl1.archived, false);

    const verifier = validatedMembers[2];
    assert.equal(verifier.tokensUsed, 12_345);
    assert.equal(verifier.budget.maxTokens, 200_000);
    assert.equal(verifier.roleSource, ROLE_SOURCE_ANVIL_STATE);
    assert.equal(verifier.workspaceMode, "inherit");

    // Verify disk export matches in-memory bundle byte-for-byte.
    const outDir = mkdtempSync(join(tmpdir(), "anvil-swarm-replay-"));
    try {
      const { boardJsonlPath, membersJsonPath } = writeBoardReplay(outDir, bundle);
      assert.equal(readFileSync(boardJsonlPath, "utf8"), bundle.boardJsonl);
      assert.equal(readFileSync(membersJsonPath, "utf8"), bundle.membersJson);
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });

  it("sorts unsorted raw board posts by seq, rejects duplicate seq, and scrubs structured metadata objects", () => {
    const rawBoard: SwarmBoard = {
      goal: "Out-of-order replay test",
      status: "active",
      members: [
        {
          name: "z-worker",
          roleId: "implementer",
          roleTitle: "Implementer",
          roleSource: ROLE_SOURCE_ANVIL_STATE,
          conversation: "conv-z",
          workspaceMode: "share",
          worktreePath: null,
          model: "anvil/llm.primary",
          budget: {
            allowedProviders: ["anvil"],
            maxTokens: 200_000,
            onLimit: "pause",
          },
          tokensUsed: 50,
          paused: false,
          fallbackActive: false,
          archived: false,
          joinedAt: 100,
        },
        {
          name: "a-worker",
          roleId: "verifier",
          roleTitle: "Verifier",
          roleSource: ROLE_SOURCE_ANVIL_STATE,
          conversation: "conv-a",
          workspaceMode: "inherit",
          worktreePath: null,
          model: "anvil/llm.primary",
          budget: {
            allowedProviders: ["anvil"],
            maxTokens: 200_000,
            onLimit: "pause",
          },
          tokensUsed: 25,
          paused: true,
          fallbackActive: false,
          archived: true,
          joinedAt: 101,
        },
      ],
      posts: [
        {
          seq: 3,
          at: 300,
          from: "z-worker",
          kind: "message",
          body: "third",
          mentions: [],
          requestId: null,
        },
        {
          seq: 1,
          at: 100,
          from: "a-worker",
          kind: "brief",
          body: "first",
          mentions: [],
          requestId: null,
        },
        {
          seq: 2,
          at: 200,
          from: "z-worker",
          kind: "review",
          body: "second",
          mentions: [],
          requestId: null,
        },
      ],
    };

    const bundle = exportBoardReplay(rawBoard);
    assert.deepEqual(
      bundle.posts.map((p) => p.seq),
      [1, 2, 3],
    );
    assert.deepEqual(
      bundle.members.map((m) => m.name),
      ["a-worker", "z-worker"],
    );
    assert.equal(bundle.members[0].archived, true);
    assert.equal(bundle.members[0].paused, true);

    // Duplicate seq fails closed.
    const dupBoard: SwarmBoard = {
      ...rawBoard,
      posts: [rawBoard.posts[0], { ...rawBoard.posts[1], seq: 3 }],
    };
    assert.throws(
      () => exportBoardReplay(dupBoard),
      (err: unknown) => err instanceof ReplayError && err.code === "DUPLICATE_SEQ",
    );

    // Structured value scrubber redacts credential keys but keeps tokensUsed/maxTokens.
    const scrubbed = scrubSecretsFromValue({
      apiKey: "plain-secret-key",
      access_token: "plain-access-token",
      tokensUsed: 9999,
      maxTokens: 200_000,
      nested: {
        authorization: "Bearer abcdef1234567890",
        note: "normal text with sk-live-1234567890abcdef",
      },
    });
    assert.equal(scrubbed.apiKey, REDACTED_VALUE);
    assert.equal(scrubbed.access_token, REDACTED_VALUE);
    assert.equal(scrubbed.tokensUsed, 9999);
    assert.equal(scrubbed.maxTokens, 200_000);
    assert.equal(scrubbed.nested.authorization, REDACTED_VALUE);
    assert.equal(scrubbed.nested.note, `normal text with ${REDACTED_VALUE}`);
    assert.equal(
      scrubSecretsFromText("acai1=secretpayload123"),
      `acai1=${REDACTED_VALUE}`,
    );
  });

  it("F-001..F-003 regressions: scrubs acai1/ari1 + escaped-quote JSON values, non-string credential fields + __proto__, and tightens pre-existing file permissions to 0600", () => {
    // F-001: acai1/ari1 in JSON and bare tokens, plus escaped quotes in JSON secret values.
    const textWithEscapedAndSigned = [
      '{"acai1": "signed-identity-payload", "ari1": "ed25519-payload"}',
      '{"password": "pass\\"inner-secret\\"end", "api_key": "k\\"v"}',
      "header acai1.v1payload_abcdef123456 and ari1.v1payload_zyxwvu987654",
    ].join("\n");
    const scrubbedText = scrubSecretsFromText(textWithEscapedAndSigned);
    assert.ok(!scrubbedText.includes("signed-identity-payload"));
    assert.ok(!scrubbedText.includes("ed25519-payload"));
    assert.ok(!scrubbedText.includes("inner-secret"));
    assert.ok(!scrubbedText.includes('k\\"v'));
    assert.ok(!scrubbedText.includes("v1payload_abcdef123456"));
    assert.ok(!scrubbedText.includes("v1payload_zyxwvu987654"));

    // F-002: non-string credential fields (object/array/number) redacted + __proto__ safety.
    const protoInput = JSON.parse(
      '{"credentials":{"user":"alice","pass":"secret"},"apiKey":["k1","k2"],"token":12345,"acai1":{"sig":"abc"},"tokensUsed":42,"__proto__":{"polluted":true}}',
    ) as Record<string, unknown>;
    const scrubbedObj = scrubSecretsFromValue(protoInput);
    assert.equal(scrubbedObj.credentials, REDACTED_VALUE);
    assert.equal(scrubbedObj.apiKey, REDACTED_VALUE);
    assert.equal(scrubbedObj.token, REDACTED_VALUE);
    assert.equal(scrubbedObj.acai1, REDACTED_VALUE);
    assert.equal(scrubbedObj.tokensUsed, 42);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(Object.getPrototypeOf(scrubbedObj), Object.prototype);
    assert.equal(
      Object.prototype.hasOwnProperty.call(scrubbedObj, "__proto__"),
      true,
    );

    // F-003: writeBoardReplay tightens pre-existing 0644 files to 0600.
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    const bundle = exportBoardReplayFromStore(store, "board-main");
    const outDir = mkdtempSync(join(tmpdir(), "anvil-swarm-replay-perms-"));
    try {
      const boardPath = join(outDir, "board.jsonl");
      const membersPath = join(outDir, "members.json");
      writeFileSync(boardPath, "old", { mode: 0o644 });
      writeFileSync(membersPath, "old", { mode: 0o644 });
      chmodSync(boardPath, 0o644);
      chmodSync(membersPath, 0o644);

      writeBoardReplay(outDir, bundle);
      assert.equal(statSync(boardPath).mode & 0o777, 0o600);
      assert.equal(statSync(membersPath).mode & 0o777, 0o600);
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });
});

describe("wake.ts — F-004..F-007 regressions", () => {
  it("F-004: does not falsely trip loop guard on first reply after multiple one-way messages", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    const wakes: WakeEvent[] = [];
    const loopTrips: LoopGuardTrippedEvent[] = [];

    const carrier = createSwarmWakeCarrier({
      store,
      now: clock.now,
      loopGuard: { maxMutualExchanges: 4, windowMs: 60_000 },
      onWake: (ev) => {
        wakes.push(ev);
      },
      onLoopGuardTripped: (ev) => {
        loopTrips.push(ev);
      },
    });

    // 5 one-way status updates from impl-1 -> verifier (0 alternations).
    for (let i = 1; i <= 5; i += 1) {
      store.postMessage({
        boardId: "board-main",
        from: "impl-1",
        body: `@verifier progress update ${i}`,
      });
      clock.advanceMs(1_000);
    }

    // First reply from verifier -> impl-1 (1 alternation < 4) must NOT be suppressed.
    store.postMessage({
      boardId: "board-main",
      from: "verifier",
      body: "@impl-1 thanks, starting verification",
    });

    assert.equal(loopTrips.length, 0);
    assert.equal(
      wakes.some(
        (w) =>
          w.memberName === "impl-1" &&
          w.post.body.includes("starting verification"),
      ),
      true,
    );

    carrier.stop();
  });

  it("F-005: releases dedupe key when onWake throws synchronously or rejects asynchronously so replayBoard can recover", async () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    const errors: string[] = [];
    let shouldFailSync = true;
    let shouldFailAsync = false;
    const delivered: WakeEvent[] = [];

    const carrier = createSwarmWakeCarrier({
      store,
      now: clock.now,
      onError: (_err, ctx) => {
        errors.push(ctx);
      },
      onWake: (ev) => {
        if (shouldFailSync) {
          throw new Error("transient sync wake failure");
        }
        if (shouldFailAsync) {
          return Promise.reject(new Error("transient async wake failure"));
        }
        delivered.push(ev);
      },
    });

    // 1) Sync failure must not consume dedupe key.
    const post1 = store.postMessage({
      boardId: "board-main",
      from: "coordinator",
      body: "@verifier retry sync test",
    });
    assert.equal(errors.length, 1);
    assert.equal(carrier.hasDelivered("board-main", "verifier", post1.seq), false);

    // Replay after recovery delivers post1.
    shouldFailSync = false;
    const replay1 = carrier.replayBoard("board-main");
    assert.equal(replay1[0].dispatched.length, 1);
    assert.equal(delivered.length, 1);
    assert.equal(carrier.hasDelivered("board-main", "verifier", post1.seq), true);

    // 2) Async rejection must release dedupe key so replay can recover.
    shouldFailAsync = true;
    const post2 = store.postMessage({
      boardId: "board-main",
      from: "coordinator",
      body: "@verifier retry async test",
    });
    // Flush microtask queue so the rejection handler runs.
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(errors.length, 2);
    assert.equal(carrier.hasDelivered("board-main", "verifier", post2.seq), false);

    shouldFailAsync = false;
    carrier.replayBoard("board-main");
    assert.equal(delivered.length, 2);
    assert.equal(delivered[1].seq, post2.seq);
    assert.equal(carrier.hasDelivered("board-main", "verifier", post2.seq), true);

    carrier.stop();
  });

  it("F-006 & F-007: still wakes monitor when stall alert post fails and isolates timer tick errors", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    const monitorWakes: MonitorWakeEvent[] = [];
    const errors: string[] = [];

    // Force postMessage to fail during stall alert posting (F-006).
    const origPostMessage = store.postMessage.bind(store);
    store.postMessage = () => {
      throw new Error("simulated store write failure");
    };

    const monitor = new SwarmStallMonitor({
      store,
      now: clock.now,
      scheduler: clock,
      onMonitorWake: (ev) => {
        monitorWakes.push(ev);
      },
      onError: (_err, ctx) => {
        errors.push(ctx);
      },
    });
    monitor.start();

    clock.advanceMs(300_000);
    assert.equal(errors.includes("monitor.post_stall_alert"), true);
    assert.equal(monitorWakes.length, 1);
    assert.equal(monitorWakes[0].reason, "interval_stall");
    assert.equal(monitorWakes[0].alertPost, null);

    // Restore postMessage, then force listBoardSummaries() to throw inside timer tick (F-007).
    store.postMessage = origPostMessage;
    store.listBoardSummaries = () => {
      throw new Error("simulated store read failure");
    };

    assert.doesNotThrow(() => clock.advanceMs(300_000));
    assert.equal(errors.includes("monitor.tick"), true);

    monitor.stop();
  });
});

describe("T801 regressions — wake storm prevention, board purge, O(M) summary, CWE-59 symlink safety, and expanded secret scrubbing", () => {
  it("emits zero worker WakeEvents on [loop-guard] trips and restricts [stall-alert] wakes strictly to monitor/coordinator", () => {
    const clock = new FakeClockAndScheduler();
    const store = new SwarmStore({
      now: clock.now,
      roles: [
        makeRole("implementer", { workspaceMode: "branch" }),
        makeRole("verifier", { workspaceMode: "inherit" }),
        makeRole("monitor", { workspaceMode: "inherit" }),
        makeRole("coordinator", { workspaceMode: "inherit" }),
      ],
    });
    store.createBoard({ boardId: "board-safe", goal: "No wake storms" });
    store.hireMember({
      boardId: "board-safe",
      name: "impl-1",
      roleId: "implementer",
      conversation: "conv-impl-1",
      joinedAt: clock.nowMs,
    });
    store.hireMember({
      boardId: "board-safe",
      name: "verifier",
      roleId: "verifier",
      conversation: "conv-verifier",
      joinedAt: clock.nowMs,
    });
    store.hireMember({
      boardId: "board-safe",
      name: "monitor",
      roleId: "monitor",
      conversation: "conv-monitor",
      joinedAt: clock.nowMs,
    });
    store.hireMember({
      boardId: "board-safe",
      name: "coordinator",
      roleId: "coordinator",
      conversation: "conv-coord",
      joinedAt: clock.nowMs,
    });

    const wakes: WakeEvent[] = [];
    const loopTrips: LoopGuardTrippedEvent[] = [];
    const carrier = createSwarmWakeCarrier({
      store,
      now: clock.now,
      loopGuard: { maxMutualExchanges: 2, windowMs: 60_000, postAlertOnTrip: true },
      onWake: (ev) => {
        wakes.push(ev);
      },
      onLoopGuardTripped: (ev) => {
        loopTrips.push(ev);
      },
    });
    const monitor = createSwarmStallMonitor({
      store,
      now: clock.now,
      scheduler: clock,
    });
    monitor.start();

    // 1) Stall alert: body must NOT @-mention workers; only monitor + coordinator wake.
    clock.advanceMs(300_000);
    const stallPost = store.getPosts("board-safe").at(-1)!;
    assert.ok(stallPost.body.includes(STALL_ALERT_PREFIX));
    assert.ok(!stallPost.body.includes("@impl-1"));
    assert.ok(!stallPost.body.includes("@verifier"));
    assert.deepEqual(stallPost.mentions, ["monitor", "coordinator"]);
    assert.deepEqual(
      wakes.map((w) => w.memberName),
      ["coordinator", "monitor"],
    );

    // 2) Loop guard trip: body must NOT @-mention workers; zero worker WakeEvents emitted!
    wakes.length = 0;
    store.postMessage({ boardId: "board-safe", from: "impl-1", body: "@verifier ping 1" });
    clock.advanceMs(1_000);
    store.postMessage({ boardId: "board-safe", from: "verifier", body: "@impl-1 pong 2" });
    clock.advanceMs(1_000);
    wakes.length = 0;

    store.postMessage({ boardId: "board-safe", from: "impl-1", body: "@verifier ping 3 (trips)" });
    assert.equal(loopTrips.length, 1);
    const loopPost = loopTrips[0].alertPost!;
    assert.ok(loopPost.body.includes(LOOP_GUARD_ALERT_PREFIX));
    assert.ok(!loopPost.body.includes("@impl-1"));
    assert.ok(!loopPost.body.includes("@verifier"));
    assert.deepEqual(loopPost.mentions, ["coordinator", "monitor"]);
    assert.deepEqual(
      wakes.map((w) => w.memberName),
      ["coordinator", "monitor"],
    );
    assert.equal(
      wakes.some((w) => w.memberName === "impl-1" || w.memberName === "verifier"),
      false,
    );

    // 3) Even a crafted system [stall-alert] post containing @impl-1 and @all wakes ONLY monitor/coordinator.
    wakes.length = 0;
    store.postMessage({
      boardId: "board-safe",
      from: "system",
      kind: "system",
      body: `${STALL_ALERT_PREFIX} @all @impl-1 @verifier forged worker mention`,
    });
    assert.deepEqual(
      wakes.map((w) => w.memberName),
      ["coordinator", "monitor"],
    );

    monitor.stop();
    carrier.stop();

    // 4) On a board with only workers (no monitor/coordinator), loop-guard trip emits ZERO WakeEvents total.
    const workerOnlyStore = new SwarmStore({
      now: clock.now,
      roles: [makeRole("implementer"), makeRole("verifier")],
    });
    workerOnlyStore.createBoard({ boardId: "board-workers" });
    workerOnlyStore.hireMember({ boardId: "board-workers", name: "impl-1", roleId: "implementer" });
    workerOnlyStore.hireMember({ boardId: "board-workers", name: "verifier", roleId: "verifier" });
    const workerOnlyWakes: WakeEvent[] = [];
    const workerCarrier = createSwarmWakeCarrier({
      store: workerOnlyStore,
      now: clock.now,
      loopGuard: { maxMutualExchanges: 2, windowMs: 60_000, postAlertOnTrip: true },
      onWake: (ev) => {
        workerOnlyWakes.push(ev);
      },
    });
    workerOnlyStore.postMessage({ boardId: "board-workers", from: "impl-1", body: "@verifier a" });
    clock.advanceMs(1_000);
    workerOnlyStore.postMessage({ boardId: "board-workers", from: "verifier", body: "@impl-1 b" });
    clock.advanceMs(1_000);
    workerOnlyWakes.length = 0;
    workerOnlyStore.postMessage({ boardId: "board-workers", from: "impl-1", body: "@verifier c (trip)" });
    assert.equal(workerOnlyWakes.length, 0);
    workerCarrier.stop();
  });

  it("purges deleted board dedupe keys and loop-guard history on board deletion", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    store.createBoard({ boardId: "board-ephemeral", goal: "Temporary board" });
    store.hireMember({
      boardId: "board-ephemeral",
      name: "impl-1",
      roleId: "implementer",
      conversation: "conv-e1",
    });
    store.hireMember({
      boardId: "board-ephemeral",
      name: "verifier",
      roleId: "verifier",
      conversation: "conv-e2",
    });

    const wakes: WakeEvent[] = [];
    const loopTrips: LoopGuardTrippedEvent[] = [];
    const carrier = createSwarmWakeCarrier({
      store,
      now: clock.now,
      loopGuard: { maxMutualExchanges: 2, windowMs: 60_000 },
      onWake: (ev) => {
        wakes.push(ev);
      },
      onLoopGuardTripped: (ev) => {
        loopTrips.push(ev);
      },
    });

    // Deliver wakes on both boards and build loop-guard history on board-ephemeral.
    store.postMessage({ boardId: "board-main", from: "coordinator", body: "@verifier keep me" });
    store.postMessage({ boardId: "board-ephemeral", from: "impl-1", body: "@verifier msg 1" });
    clock.advanceMs(1_000);
    store.postMessage({ boardId: "board-ephemeral", from: "verifier", body: "@impl-1 msg 2" });

    assert.equal(carrier.hasDelivered("board-ephemeral", "verifier", 1), true);
    assert.equal(carrier.hasDelivered("board-ephemeral", "impl-1", 2), true);
    assert.equal(carrier.hasDelivered("board-main", "verifier", 1), true);

    // Deleting board-ephemeral purges its keys cleanly without affecting board-main.
    assert.equal(store.deleteBoard("board-ephemeral"), true);
    assert.equal(carrier.hasDelivered("board-ephemeral", "verifier", 1), false);
    assert.equal(carrier.hasDelivered("board-ephemeral", "impl-1", 2), false);
    assert.equal(carrier.hasDelivered("board-main", "verifier", 1), true);
    assert.deepEqual(carrier.exportDeliveredKeys(), [
      buildWakeDedupeKey("board-main", "verifier", 1),
    ]);

    // Recreating board-ephemeral starts fresh: seq 1 delivers and loop-guard does not inherit old history.
    wakes.length = 0;
    store.createBoard({ boardId: "board-ephemeral", goal: "Recreated board" });
    store.hireMember({ boardId: "board-ephemeral", name: "impl-1", roleId: "implementer" });
    store.hireMember({ boardId: "board-ephemeral", name: "verifier", roleId: "verifier" });
    store.postMessage({ boardId: "board-ephemeral", from: "impl-1", body: "@verifier fresh msg 1" });
    assert.equal(loopTrips.length, 0);
    assert.equal(wakes.length, 1);
    assert.equal(wakes[0].seq, 1);

    carrier.stop();
  });

  it("avoids quadratic getBoard()/listBoards() post clones during SwarmWakeCarrier.processPost, SwarmStallMonitor.checkBoard, and monitor.tick()", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);

    let getBoardCalls = 0;
    let listBoardsCalls = 0;
    let getBoardSummaryCalls = 0;
    let listBoardSummariesCalls = 0;
    const origGetBoard = store.getBoard.bind(store);
    const origListBoards = store.listBoards.bind(store);
    const origGetBoardSummary = store.getBoardSummary.bind(store);
    const origListBoardSummaries = store.listBoardSummaries.bind(store);
    store.getBoard = (id: string) => {
      getBoardCalls += 1;
      return origGetBoard(id);
    };
    store.listBoards = () => {
      listBoardsCalls += 1;
      return origListBoards();
    };
    store.getBoardSummary = (id: string) => {
      getBoardSummaryCalls += 1;
      return origGetBoardSummary(id);
    };
    store.listBoardSummaries = () => {
      listBoardSummariesCalls += 1;
      return origListBoardSummaries();
    };

    const carrier = createSwarmWakeCarrier({ store, now: clock.now });
    const monitor = createSwarmStallMonitor({ store, now: clock.now, scheduler: clock });
    monitor.start();

    for (let i = 1; i <= 100; i += 1) {
      store.postMessage({
        boardId: "board-main",
        from: "operator",
        body: `@verifier status update ${i}`,
      });
    }
    monitor.checkBoard("board-main");
    monitor.tick();
    carrier.replayBoard("board-main");

    assert.equal(getBoardCalls, 0);
    assert.equal(listBoardsCalls, 0);
    assert.ok(getBoardSummaryCalls >= 200);
    assert.equal(listBoardSummariesCalls, 1);

    monitor.stop();
    carrier.stop();
  });

  it("hardens writeBoardReplay against CWE-59 symlink overwrites (dirPath, trailing slash, board.jsonl, members.json)", () => {
    const clock = new FakeClockAndScheduler();
    const store = setupStoreWithMembers(clock);
    store.postMessage({
      boardId: "board-main",
      from: "operator",
      body: "@verifier prepare replay",
    });
    const bundle = exportBoardReplayFromStore(store, "board-main");

    const baseDir = mkdtempSync(join(tmpdir(), "anvil-swarm-cwe59-"));
    try {
      const victimDir = join(baseDir, "victim-dir");
      mkdirSync(victimDir);
      const victimFile = join(baseDir, "victim.txt");
      writeFileSync(victimFile, "do-not-overwrite", "utf8");

      // 1) Symlinked dirPath (and with trailing slash) must fail closed.
      const symlinkDir = join(baseDir, "link-dir");
      symlinkSync(victimDir, symlinkDir);
      assert.throws(
        () => writeBoardReplay(symlinkDir, bundle),
        (err: unknown) => err instanceof ReplayError && err.code === "UNSAFE_PATH",
      );
      assert.throws(
        () => writeBoardReplay(`${symlinkDir}/`, bundle),
        (err: unknown) => err instanceof ReplayError && err.code === "UNSAFE_PATH",
      );
      assert.deepEqual(readdirSync(victimDir), []);

      // 2) Dangling symlink dirPath must fail closed.
      const danglingDir = join(baseDir, "dangling-dir");
      symlinkSync(join(baseDir, "nonexistent-target"), danglingDir);
      assert.throws(
        () => writeBoardReplay(danglingDir, bundle),
        (err: unknown) => err instanceof ReplayError && err.code === "UNSAFE_PATH",
      );

      // 3) Symlinked board.jsonl must fail closed without touching victimFile.
      const caseBoardSym = join(baseDir, "case-board-sym");
      mkdirSync(caseBoardSym);
      symlinkSync(victimFile, join(caseBoardSym, "board.jsonl"));
      assert.throws(
        () => writeBoardReplay(caseBoardSym, bundle),
        (err: unknown) => err instanceof ReplayError && err.code === "UNSAFE_PATH",
      );
      assert.equal(readFileSync(victimFile, "utf8"), "do-not-overwrite");

      // 4) Symlinked members.json must fail closed before writing board.jsonl or touching victimFile.
      const caseMembersSym = join(baseDir, "case-members-sym");
      mkdirSync(caseMembersSym);
      symlinkSync(victimFile, join(caseMembersSym, "members.json"));
      assert.throws(
        () => writeBoardReplay(caseMembersSym, bundle),
        (err: unknown) => err instanceof ReplayError && err.code === "UNSAFE_PATH",
      );
      assert.equal(readFileSync(victimFile, "utf8"), "do-not-overwrite");
      assert.deepEqual(readdirSync(caseMembersSym), ["members.json"]);

      // 5) Non-regular file at board.jsonl (e.g. directory) fails closed.
      const caseDirTarget = join(baseDir, "case-dir-target");
      mkdirSync(caseDirTarget);
      mkdirSync(join(caseDirTarget, "board.jsonl"));
      assert.throws(
        () => writeBoardReplay(caseDirTarget, bundle),
        (err: unknown) => err instanceof ReplayError && err.code === "UNSAFE_PATH",
      );

      // 6) Valid write atomically writes 0600 files with no leftover temp files.
      const cleanDir = join(baseDir, "clean-out");
      const { boardJsonlPath, membersJsonPath } = writeBoardReplay(cleanDir, bundle);
      assert.equal(statSync(boardJsonlPath).mode & 0o777, 0o600);
      assert.equal(statSync(membersJsonPath).mode & 0o777, 0o600);
      assert.deepEqual(readdirSync(cleanDir).sort(), ["board.jsonl", "members.json"]);
      assert.equal(readFileSync(boardJsonlPath, "utf8"), bundle.boardJsonl);
      assert.equal(readFileSync(membersJsonPath, "utf8"), bundle.membersJson);
    } finally {
      rmSync(baseDir, { recursive: true, force: true });
    }
  });

  it("expands scrubSecretsFromText for hrt1., csrf1., padded acai1.=/base64, URL userinfo while preserving benign messages like 'Unexpected token: }'", () => {
    const sample = [
      "runtime hrt1.eyJzdWIiOiJ0ZXN0In0=.c2lnbmF0dXJl==",
      "csrf csrf1.payload_abc123.sig_def456=",
      "identity acai1.eyJzdWIiOiIxIn0=.c2ln==",
      "short padded acai1.=abc==",
      "ari ari1.eyJ1IjoxfQ==.sig=",
      "Authorization: Bearer dXNlcjpwYXNzd29yZA==",
      "git clone https://alice:s3cr3tPass@git.example.test/org/repo.git",
      "http://bob:hunter2@127.0.0.1:8080/api/v1",
      "https://ghp_SyntheticTokenValue1234567890@git.example.test/org/repo.git",
      "git://deploy:secretpass@git.example.test/org/repo.git",
      "ssh://user:sshpass@git.example.test/org/repo.git",
      "token=real_secret_value_123==",
      "Benign URL: https://bench.example.test/path?email=alice@example.test",
      "Benign mention URL: https://bench.example.test/users/@alice",
      "SyntaxError: Unexpected token: }",
      "Unexpected token: }",
      "Unexpected token: ]",
      'Unexpected token: "}"',
      "Unexpected token: '<'",
      "Unexpected token: EOF",
      "Unexpected token: undefined",
      "Unexpected token: null",
      "Unexpected token: opaque_session_abc123",
      "unexpected token=secret_assignment_xyz",
    ].join("\n");

    const scrubbed = scrubSecretsFromText(sample);

    // Every secret must be redacted completely (including base64 `=` padding).
    for (const leaked of [
      "hrt1.",
      "c2lnbmF0dXJl",
      "csrf1.",
      "sig_def456",
      "acai1.",
      "ari1.",
      "dXNlcjpwYXNzd29yZA",
      "alice:s3cr3tPass",
      "s3cr3tPass",
      "bob:hunter2",
      "hunter2",
      "ghp_SyntheticTokenValue1234567890",
      "deploy:secretpass",
      "user:sshpass",
      "real_secret_value_123",
      "opaque_session_abc123",
      "secret_assignment_xyz",
    ]) {
      assert.equal(
        scrubbed.includes(leaked),
        false,
        `expected "${leaked}" to be redacted in:\n${scrubbed}`,
      );
    }

    assert.ok(scrubbed.includes(`https://${REDACTED_VALUE}@git.example.test/org/repo.git`));
    assert.ok(scrubbed.includes(`http://${REDACTED_VALUE}@127.0.0.1:8080/api/v1`));
    assert.ok(scrubbed.includes(`git://${REDACTED_VALUE}@git.example.test/org/repo.git`));
    assert.ok(scrubbed.includes(`ssh://${REDACTED_VALUE}@git.example.test/org/repo.git`));
    assert.ok(scrubbed.includes(`token=${REDACTED_VALUE}`));
    assert.ok(scrubbed.includes(`Unexpected token: ${REDACTED_VALUE}`));
    assert.ok(scrubbed.includes(`unexpected token=${REDACTED_VALUE}`));
    assert.equal(scrubbed.includes(`${REDACTED_VALUE}=`), false);

    // Benign URLs and parser error messages must remain completely intact.
    assert.ok(
      scrubbed.includes(
        "Benign URL: https://bench.example.test/path?email=alice@example.test",
      ),
    );
    assert.ok(
      scrubbed.includes("Benign mention URL: https://bench.example.test/users/@alice"),
    );
    assert.ok(scrubbed.includes("SyntaxError: Unexpected token: }"));
    assert.ok(scrubbed.includes("\nUnexpected token: }\n"));
    assert.ok(scrubbed.includes("\nUnexpected token: ]\n"));
    assert.ok(scrubbed.includes('\nUnexpected token: "}"\n'));
    assert.ok(scrubbed.includes("\nUnexpected token: '<'\n"));
    assert.ok(scrubbed.includes("\nUnexpected token: EOF\n"));
    assert.ok(scrubbed.includes("\nUnexpected token: undefined\n"));
    assert.ok(scrubbed.includes("\nUnexpected token: null\n"));

    // Idempotent on second pass.
    assert.equal(scrubSecretsFromText(scrubbed), scrubbed);
  });
});
