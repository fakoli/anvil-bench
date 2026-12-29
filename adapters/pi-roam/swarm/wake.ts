/**
 * Durable board-only `@mention` wake carrier, ping-pong loop guard, and
 * deterministic stall monitor for `anvil.swarm`.
 *
 * Implements:
 * - Board-only `@mention` wakeup dispatch subscribed to `SwarmStore`
 * - Strict filtering: only active, non-paused, non-archived members matching
 *   parsed `@mentions` (`@<name>` or `@all`) receive wakeups; self-authored
 *   posts are skipped unless explicitly targeted by budget-alert rules
 * - Immediate wakeup of active `monitor` members on `kind: "budget"` and
 *   stall alert posts
 * - Idempotent `(boardId, memberName, seq)` deduplication surviving replays
 * - Fail-closed rejection of direct peer-to-peer DMs (`sendDirectMessage`)
 * - Sliding-window mutual `@mention` ping-pong loop guard
 * - Deterministic stall monitor with configurable interval (default `300s`
 *   from `policy.monitorIntervalSeconds`) and injectable clock/scheduler
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { roomResponder } from "./participation.ts";
import { CONTRACT_LIMITS } from "./contract.ts";
import type { BoardPost, SwarmMember } from "./contract.ts";
import {
  MENTION_ALL,
  MENTION_COORDINATOR,
  extractMentions,
  mentionsTargetMember,
} from "./mentions.ts";
import { SwarmStore } from "./server.ts";
import type { SwarmStoreEvent } from "./server.ts";

export const MENTION_MONITOR = "monitor";
export const DEFAULT_LOOP_GUARD_MAX_EXCHANGES = 6;
export const DEFAULT_LOOP_GUARD_WINDOW_MS = 60_000;
export const STALL_ALERT_PREFIX = "[stall-alert]";
export const LOOP_GUARD_ALERT_PREFIX = "[loop-guard]";

export type WakeCarrierErrorCode =
  | "DIRECT_DM_FORBIDDEN"
  | "INVALID_CONFIG"
  | "BOARD_NOT_FOUND";

export class WakeCarrierError extends Error {
  readonly code: WakeCarrierErrorCode;

  constructor(code: WakeCarrierErrorCode, message: string) {
    super(message);
    this.name = "WakeCarrierError";
    this.code = code;
  }
}

export type WakeReason =
  | "mention"
  | "broadcast"
  | "budget_alert"
  | "stall_alert";

export interface WakeEvent {
  readonly dedupeKey: string;
  readonly boardId: string;
  readonly memberName: string;
  readonly roleId: string;
  readonly conversationId: string | null;
  readonly seq: number;
  readonly post: BoardPost;
  readonly reason: WakeReason;
  readonly at: number;
}

export interface LoopGuardConfig {
  /** Maximum mutual `@mention` exchanges between two bots within `windowMs`. Default `6`. */
  readonly maxMutualExchanges?: number;
  /** Sliding window in milliseconds for counting mutual exchanges. Default `60000`. */
  readonly windowMs?: number;
  /** Whether to post a `kind: "system"` alert on the board when tripped. Default `true`. */
  readonly postAlertOnTrip?: boolean;
}

export interface LoopGuardTrippedEvent {
  readonly boardId: string;
  readonly from: string;
  readonly target: string;
  readonly seq: number;
  readonly exchangeCount: number;
  readonly maxMutualExchanges: number;
  readonly windowMs: number;
  readonly alertPost: BoardPost | null;
  readonly at: number;
}

export interface DirectMessageAttempt {
  readonly from: string;
  readonly to: string;
  readonly body: string;
  readonly boardId?: string;
}

export interface SwarmWakeCarrierOptions {
  readonly routeToCoordinator?: boolean;
  readonly store: SwarmStore;
  readonly onWake?: (event: WakeEvent) => void | Promise<void>;
  readonly onLoopGuardTripped?: (event: LoopGuardTrippedEvent) => void | Promise<void>;
  readonly onError?: (error: unknown, context: string) => void;
  readonly now?: () => number;
  readonly loopGuard?: LoopGuardConfig;
  /** Pre-seeded `(boardId, memberName, seq)` dedupe keys restored across restarts. */
  readonly initialDeliveredKeys?: Iterable<string>;
  /** Automatically subscribe to `store` upon construction. Default `true`. */
  readonly autoSubscribe?: boolean;
}

export interface DispatchPostResult {
  readonly boardId: string;
  readonly seq: number;
  readonly dispatched: WakeEvent[];
  readonly skippedDuplicates: string[];
  readonly suppressedByLoopGuard: string[];
}

export interface MonitorScheduler {
  setInterval(callback: () => void, intervalMs: number): unknown;
  clearInterval(handle: unknown): void;
}

export type MonitorWakeReason = "interval_stall" | "budget_alert" | "stall_alert";

export interface MonitorWakeEvent {
  readonly boardId: string;
  readonly reason: MonitorWakeReason;
  readonly at: number;
  readonly stalledForMs: number;
  readonly stalledMembers: string[];
  readonly triggerPost: BoardPost | null;
  readonly alertPost: BoardPost | null;
}

export interface StallCheckResult {
  readonly boardId: string;
  readonly stalled: boolean;
  readonly stalledForMs: number;
  readonly thresholdMs: number;
  readonly activeMembers: string[];
  readonly alertPost: BoardPost | null;
}

export interface SwarmStallMonitorOptions {
  readonly store: SwarmStore;
  readonly now?: () => number;
  readonly scheduler?: MonitorScheduler;
  /** Override poll interval in seconds (default: `policy.monitorIntervalSeconds`, i.e. `300`). */
  readonly intervalSeconds?: number;
  /** Inactivity threshold in seconds before a board is considered stalled (default: `intervalSeconds`). */
  readonly stallThresholdSeconds?: number;
  /** Whether to append a `kind: "system"` stall alert post when a stall is detected. Default `true`. */
  readonly postStallAlerts?: boolean;
  readonly onMonitorWake?: (event: MonitorWakeEvent) => void | Promise<void>;
  readonly onError?: (error: unknown, context: string) => void;
}

interface PairExchangeRecord {
  readonly at: number;
  readonly from: string;
  readonly to: string;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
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

/**
 * Builds the canonical idempotent dedupe key for `(boardId, memberName, seq)`.
 */
export function buildWakeDedupeKey(
  boardId: string,
  memberName: string,
  seq: number,
): string {
  return `${boardId}\0${memberName}\0${seq}`;
}

/**
 * Fails closed when any delivery path attempts to bypass the public Agent
 * Message Board (e.g., direct peer-to-peer `send` / `dm` channels).
 */
export function assertBoardOnlyDelivery(channel: string): void {
  if (channel !== "board") {
    throw new WakeCarrierError(
      "DIRECT_DM_FORBIDDEN",
      `Non-board delivery channel "${String(channel)}" is forbidden; swarm workers must coordinate strictly via board-only @mention posts`,
    );
  }
}

/**
 * Returns true if `post` is a stall or loop-guard system alert that should
 * wake `@monitor` immediately.
 */
export function isStallAlertPost(post: BoardPost): boolean {
  if (post.kind !== "system") {
    return false;
  }
  return (
    post.body.includes(STALL_ALERT_PREFIX) ||
    post.body.includes(LOOP_GUARD_ALERT_PREFIX)
  );
}

function isMonitorMember(member: SwarmMember): boolean {
  return member.roleId === MENTION_MONITOR || member.name === MENTION_MONITOR;
}

function isCoordinatorMember(member: SwarmMember): boolean {
  return (
    member.roleId === MENTION_COORDINATOR ||
    member.name === MENTION_COORDINATOR
  );
}

function extractBoardIdFromDedupeKey(dedupeKey: string): string {
  const sep = dedupeKey.indexOf("\0");
  return sep > 0 ? dedupeKey.slice(0, sep) : "";
}

function buildPairKey(a: string, b: string): string {
  return a < b ? `${a}\0${b}` : `${b}\0${a}`;
}

function defaultScheduler(): MonitorScheduler {
  return {
    setInterval(callback: () => void, intervalMs: number): unknown {
      const handle = globalThis.setInterval(callback, intervalMs);
      if (
        typeof handle === "object" &&
        handle !== null &&
        "unref" in handle &&
        typeof (handle as { unref?: unknown }).unref === "function"
      ) {
        (handle as { unref: () => void }).unref();
      }
      return handle;
    },
    clearInterval(handle: unknown): void {
      globalThis.clearInterval(handle as ReturnType<typeof globalThis.setInterval>);
    },
  };
}

function validateIntervalSeconds(value: number, label: string): number {
  if (
    !Number.isSafeInteger(value) ||
    value < CONTRACT_LIMITS.monitorIntervalMinSeconds
  ) {
    throw new WakeCarrierError(
      "INVALID_CONFIG",
      `${label} must be a safe integer >= ${CONTRACT_LIMITS.monitorIntervalMinSeconds} seconds (received ${String(value)})`,
    );
  }
  return value;
}

export class SwarmWakeCarrier {
  readonly #routeToCoordinator: boolean;
  readonly #store: SwarmStore;
  readonly #onWake?: (event: WakeEvent) => void | Promise<void>;
  readonly #onLoopGuardTripped?: (
    event: LoopGuardTrippedEvent,
  ) => void | Promise<void>;
  readonly #onError?: (error: unknown, context: string) => void;
  readonly #now: () => number;
  readonly #maxMutualExchanges: number;
  readonly #loopWindowMs: number;
  readonly #postLoopAlert: boolean;
  readonly #deliveredKeysByBoard = new Map<string, Set<string>>();
  readonly #pairHistoryByBoard = new Map<string, Map<string, PairExchangeRecord[]>>();
  #unsubscribe: (() => void) | null = null;

  constructor(options: SwarmWakeCarrierOptions) {
    this.#store = options.store;
    this.#routeToCoordinator = options.routeToCoordinator ?? false;
    this.#onWake = options.onWake;
    this.#onLoopGuardTripped = options.onLoopGuardTripped;
    this.#onError = options.onError;
    this.#now = options.now ?? (() => Date.now());

    const maxExchanges =
      options.loopGuard?.maxMutualExchanges ?? DEFAULT_LOOP_GUARD_MAX_EXCHANGES;
    if (!Number.isSafeInteger(maxExchanges) || maxExchanges < 1) {
      throw new WakeCarrierError(
        "INVALID_CONFIG",
        `loopGuard.maxMutualExchanges must be a safe integer >= 1 (received ${String(maxExchanges)})`,
      );
    }
    const windowMs =
      options.loopGuard?.windowMs ?? DEFAULT_LOOP_GUARD_WINDOW_MS;
    if (!Number.isSafeInteger(windowMs) || windowMs < 1) {
      throw new WakeCarrierError(
        "INVALID_CONFIG",
        `loopGuard.windowMs must be a safe integer >= 1 (received ${String(windowMs)})`,
      );
    }

    this.#maxMutualExchanges = maxExchanges;
    this.#loopWindowMs = windowMs;
    this.#postLoopAlert = options.loopGuard?.postAlertOnTrip ?? true;

    if (options.initialDeliveredKeys) {
      for (const key of options.initialDeliveredKeys) {
        if (typeof key === "string" && key.length > 0) {
          this.#addDeliveredKey(extractBoardIdFromDedupeKey(key), key);
        }
      }
    }

    if (options.autoSubscribe !== false) {
      this.start();
    }
  }

  /**
   * Subscribes to `SwarmStore` board post events. Idempotent if already started.
   */
  start(): void {
    if (this.#unsubscribe !== null) {
      return;
    }
    this.#unsubscribe = this.#store.subscribe((event: SwarmStoreEvent) => {
      if (event.type === "board.post") {
        this.processPost(event.boardId, event.post);
      } else if (event.type === "board.deleted") {
        this.purgeBoard(event.boardId);
      }
    });
  }

  /**
   * Purges all per-board wake deduplication keys and loop-guard pair history
   * for `boardId` so deleted boards never leak unbounded memory.
   */
  purgeBoard(boardId: string): void {
    this.#deliveredKeysByBoard.delete(boardId);
    this.#pairHistoryByBoard.delete(boardId);
  }

  #addDeliveredKey(boardId: string, dedupeKey: string): void {
    let boardKeys = this.#deliveredKeysByBoard.get(boardId);
    if (!boardKeys) {
      boardKeys = new Set<string>();
      this.#deliveredKeysByBoard.set(boardId, boardKeys);
    }
    boardKeys.add(dedupeKey);
  }

  #deleteDeliveredKey(boardId: string, dedupeKey: string): void {
    const boardKeys = this.#deliveredKeysByBoard.get(boardId);
    if (!boardKeys) {
      return;
    }
    boardKeys.delete(dedupeKey);
    if (boardKeys.size === 0) {
      this.#deliveredKeysByBoard.delete(boardId);
    }
  }

  /**
   * Unsubscribes from `SwarmStore`.
   */
  stop(): void {
    if (this.#unsubscribe !== null) {
      this.#unsubscribe();
      this.#unsubscribe = null;
    }
  }

  /**
   * Fails closed on any attempt to send a direct peer-to-peer bot message
   * outside the shared Agent Message Board.
   */
  sendDirectMessage(attempt: DirectMessageAttempt): never {
    throw new WakeCarrierError(
      "DIRECT_DM_FORBIDDEN",
      `Direct peer-to-peer DM from "${attempt.from}" to "${attempt.to}" is forbidden; post to the shared Agent Message Board with @${attempt.to} instead`,
    );
  }

  /**
   * Alias for `sendDirectMessage`, ensuring direct `send` calls fail closed.
   */
  send(attempt: DirectMessageAttempt): never {
    return this.sendDirectMessage(attempt);
  }

  hasDelivered(boardId: string, memberName: string, seq: number): boolean {
    const dedupeKey = buildWakeDedupeKey(boardId, memberName, seq);
    return this.#deliveredKeysByBoard.get(boardId)?.has(dedupeKey) ?? false;
  }

  exportDeliveredKeys(): string[] {
    const allKeys: string[] = [];
    for (const boardKeys of this.#deliveredKeysByBoard.values()) {
      for (const key of boardKeys) {
        allKeys.push(key);
      }
    }
    return allKeys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  }

  /**
   * Replays all existing posts on `boardId` in ascending `seq` order.
   * Already-delivered `(boardId, memberName, seq)` tuples are skipped
   * idempotently so crash-replays never double-wake a bot.
   */
  replayBoard(boardId: string): DispatchPostResult[] {
    const summary = this.#store.getBoardSummary(boardId);
    if (!summary) {
      throw new WakeCarrierError(
        "BOARD_NOT_FOUND",
        `Swarm board "${boardId}" not found`,
      );
    }
    const sortedPosts = this.#store.getPosts(boardId).sort((a, b) => a.seq - b.seq);
    const results: DispatchPostResult[] = [];
    for (const post of sortedPosts) {
      results.push(this.processPost(boardId, post));
    }
    return results;
  }

  /**
   * Evaluates a single `BoardPost` and dispatches durable wakeups to all
   * eligible active, non-paused, non-archived members.
   */
  processPost(boardId: string, post: BoardPost): DispatchPostResult {
    const result: DispatchPostResult = {
      boardId,
      seq: post.seq,
      dispatched: [],
      skippedDuplicates: [],
      suppressedByLoopGuard: [],
    };

    const board = this.#store.getBoardSummary(boardId);
    if (!board || board.status !== "active") {
      return result;
    }

    const mentions =
      post.mentions.length > 0 ? post.mentions : extractMentions(post.body);
    const isBudgetAlert = post.kind === "budget";
    const isStallAlert = isStallAlertPost(post);
    const senderIsMember = board.members.some(
      (m) => m.name === post.from && !m.archived,
    );

    let recipients = mentions;
    if (this.#routeToCoordinator && !senderIsMember && post.kind === "message") {
      // In "@coordinator ask @lead and @motion", the latter handles are
      // instructions for the coordinator. Only its assignment should wake them.
      const addressed = board.members.find(m => m.name === mentions[0] && isCoordinatorMember(m));
      if (!mentions.length) {
        // Skip whole-message pleasantries before inference. Greetings followed by work still pass.
        const words = post.body.trim().toLowerCase().replace(/[.,!?…]+$/u, "");
        if (/^(?:(?:hi|hello|hey|good (?:morning|afternoon|evening))(?: (?:there|team|all|everyone|folks))?|how(?:'s| is) it going|how are you|thanks?(?: you)?|thank you|ok(?:ay)?|got it|sounds good|bye)$/.test(words)) return result;
        const responder = roomResponder(board.members, post.body);
        if (!responder || this.#store.coolingDown(boardId, responder)) return result;
        recipients = [responder.name];
      }
      else if (addressed && post.body.trimStart().startsWith("@" + addressed.name))
        recipients = [addressed.name];
    }
    const eligibleTargets = this.#resolveTargets(
      board.members,
      post,
      recipients,
      isBudgetAlert,
      isStallAlert,
    );

    for (const { member, reason } of eligibleTargets) {
      const dedupeKey = buildWakeDedupeKey(boardId, member.name, post.seq);
      if (this.#deliveredKeysByBoard.get(boardId)?.has(dedupeKey)) {
        result.skippedDuplicates.push(member.name);
        continue;
      }

      if (
        senderIsMember &&
        !isBudgetAlert &&
        !isStallAlert &&
        post.from !== member.name
      ) {
        const tripped = this.#checkAndRecordLoopGuard(
          boardId,
          post,
          member.name,
        );
        if (tripped) {
          result.suppressedByLoopGuard.push(member.name);
          continue;
        }
      }

      this.#addDeliveredKey(boardId, dedupeKey);
      const wakeEvent: WakeEvent = {
        dedupeKey,
        boardId,
        memberName: member.name,
        roleId: member.roleId,
        conversationId: member.conversation,
        seq: post.seq,
        post: clonePost(post),
        reason,
        at: this.#now(),
      };
      const dispatchedOk = this.#invokeWake(wakeEvent);
      if (dispatchedOk) {
        result.dispatched.push(wakeEvent);
      }
    }

    return result;
  }

  #resolveTargets(
    members: readonly SwarmMember[],
    post: BoardPost,
    mentions: readonly string[],
    isBudgetAlert: boolean,
    isStallAlert: boolean,
  ): Array<{ member: SwarmMember; reason: WakeReason }> {
    const targets: Array<{ member: SwarmMember; reason: WakeReason }> = [];
    const sortedMembers = [...members].sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );

    for (const member of sortedMembers) {
      if (member.archived || member.paused) {
        continue;
      }

      const explicitlyNamed = mentions.includes(member.name);
      const broadcastTargeted = mentions.includes(MENTION_ALL);
      const targetedByMention = mentionsTargetMember(mentions, member.name);

      if (post.from === member.name) {
        // Never wake a member on its own post unless explicitly targeted by a budget alert rule.
        if (isBudgetAlert && explicitlyNamed) {
          targets.push({ member, reason: "budget_alert" });
        }
        continue;
      }

      if (isBudgetAlert) {
        if (explicitlyNamed || broadcastTargeted || isMonitorMember(member)) {
          targets.push({ member, reason: "budget_alert" });
        }
        continue;
      }

      if (isStallAlert) {
        // Restrict stall and loop-guard system alert wakes strictly to monitor/coordinator.
        if (isMonitorMember(member) || isCoordinatorMember(member)) {
          targets.push({ member, reason: "stall_alert" });
        }
        continue;
      }

      if (targetedByMention) {
        targets.push({
          member,
          reason: explicitlyNamed ? "mention" : "broadcast",
        });
      }
    }

    return targets;
  }

  #checkAndRecordLoopGuard(
    boardId: string,
    post: BoardPost,
    targetMember: string,
  ): boolean {
    const now = this.#now();
    const pairKey = buildPairKey(post.from, targetMember);
    const cutoff = now - this.#loopWindowMs;

    let boardPairs = this.#pairHistoryByBoard.get(boardId);
    if (!boardPairs) {
      boardPairs = new Map<string, PairExchangeRecord[]>();
      this.#pairHistoryByBoard.set(boardId, boardPairs);
    }

    const existing = boardPairs.get(pairKey) ?? [];
    const recent = existing.filter((entry) => entry.at >= cutoff);

    // Count actual back-and-forth direction alternations in the sliding window
    // including this candidate exchange, so one-way status updates followed by
    // a single reply do not falsely trip the ping-pong loop guard.
    const candidateEntry: PairExchangeRecord = {
      at: now,
      from: post.from,
      to: targetMember,
    };
    const sequence = [...recent, candidateEntry];
    let alternations = 0;
    for (let i = 1; i < sequence.length; i += 1) {
      if (sequence[i].from !== sequence[i - 1].from) {
        alternations += 1;
      }
    }

    if (alternations >= this.#maxMutualExchanges) {
      boardPairs.set(pairKey, recent);
      let alertPost: BoardPost | null = null;
      if (this.#postLoopAlert) {
        try {
          alertPost = this.#store.postMessage({
            boardId,
            from: "system",
            kind: "system",
            body: `${LOOP_GUARD_ALERT_PREFIX} @${MENTION_COORDINATOR} @${MENTION_MONITOR} Suppressed ping-pong loop between ${post.from} and ${targetMember} (${alternations} mutual alternations within ${this.#loopWindowMs}ms; cap=${this.#maxMutualExchanges}).`,
            requestId: `loop-guard:${boardId}:${pairKey.replace("\0", "-")}:${post.seq}`,
            at: now,
          });
        } catch (err) {
          this.#reportError(err, "loop_guard.post_alert");
        }
      }

      const trippedEvent: LoopGuardTrippedEvent = {
        boardId,
        from: post.from,
        target: targetMember,
        seq: post.seq,
        exchangeCount: alternations,
        maxMutualExchanges: this.#maxMutualExchanges,
        windowMs: this.#loopWindowMs,
        alertPost,
        at: now,
      };
      this.#invokeLoopGuard(trippedEvent);
      return true;
    }

    recent.push(candidateEntry);
    boardPairs.set(pairKey, recent);
    return false;
  }

  #invokeWake(event: WakeEvent): boolean {
    if (!this.#onWake) {
      return true;
    }
    try {
      const res: unknown = this.#onWake(event);
      if (isPromiseLike(res)) {
        void Promise.resolve(res).catch((err: unknown) => {
          this.#deleteDeliveredKey(event.boardId, event.dedupeKey);
          this.#reportError(err, "wake.dispatch");
        });
      }
      return true;
    } catch (err) {
      this.#deleteDeliveredKey(event.boardId, event.dedupeKey);
      this.#reportError(err, "wake.dispatch");
      return false;
    }
  }

  #invokeLoopGuard(event: LoopGuardTrippedEvent): void {
    if (!this.#onLoopGuardTripped) {
      return;
    }
    try {
      const res: unknown = this.#onLoopGuardTripped(event);
      if (isPromiseLike(res)) {
        void Promise.resolve(res).catch((err: unknown) => {
          this.#reportError(err, "loop_guard.callback");
        });
      }
    } catch (err) {
      this.#reportError(err, "loop_guard.callback");
    }
  }

  #reportError(error: unknown, context: string): void {
    if (!this.#onError) {
      return;
    }
    try {
      this.#onError(error, context);
    } catch {
      // Isolate error handler failures.
    }
  }
}

export class SwarmStallMonitor {
  readonly #store: SwarmStore;
  readonly #now: () => number;
  readonly #scheduler: MonitorScheduler;
  readonly #pinnedIntervalSeconds: number | null;
  readonly #pinnedThresholdSeconds: number | null;
  readonly #postStallAlerts: boolean;
  readonly #onMonitorWake?: (event: MonitorWakeEvent) => void | Promise<void>;
  readonly #onError?: (error: unknown, context: string) => void;
  #activeIntervalSeconds: number;
  #timerHandle: unknown = null;
  #unsubscribe: (() => void) | null = null;
  #running = false;

  constructor(options: SwarmStallMonitorOptions) {
    this.#store = options.store;
    this.#now = options.now ?? (() => Date.now());
    this.#scheduler = options.scheduler ?? defaultScheduler();
    this.#postStallAlerts = options.postStallAlerts ?? true;
    this.#onMonitorWake = options.onMonitorWake;
    this.#onError = options.onError;

    this.#pinnedIntervalSeconds =
      options.intervalSeconds !== undefined
        ? validateIntervalSeconds(options.intervalSeconds, "intervalSeconds")
        : null;
    this.#pinnedThresholdSeconds =
      options.stallThresholdSeconds !== undefined
        ? validateIntervalSeconds(
            options.stallThresholdSeconds,
            "stallThresholdSeconds",
          )
        : null;

    this.#activeIntervalSeconds =
      this.#pinnedIntervalSeconds ?? this.#store.getPolicy().monitorIntervalSeconds;
  }

  get intervalSeconds(): number {
    return this.#activeIntervalSeconds;
  }

  get stallThresholdSeconds(): number {
    return this.#pinnedThresholdSeconds ?? this.#activeIntervalSeconds;
  }

  get running(): boolean {
    return this.#running;
  }

  /**
   * Starts the deterministic periodic stall timer and subscribes to
   * `SwarmStore` for immediate `budget` / stall alert wakeups.
   */
  start(): void {
    if (this.#running) {
      return;
    }
    this.#running = true;
    this.#activeIntervalSeconds =
      this.#pinnedIntervalSeconds ?? this.#store.getPolicy().monitorIntervalSeconds;

    this.#scheduleTimer();
    this.#unsubscribe = this.#store.subscribe((event: SwarmStoreEvent) => {
      if (event.type === "policy.updated") {
        if (
          this.#pinnedIntervalSeconds === null &&
          event.policy.monitorIntervalSeconds !== this.#activeIntervalSeconds
        ) {
          this.#activeIntervalSeconds = event.policy.monitorIntervalSeconds;
          this.#rescheduleTimer();
        }
        return;
      }

      if (event.type === "board.post") {
        if (event.post.kind === "budget") {
          this.#emitImmediateAlert(event.boardId, "budget_alert", event.post);
        } else if (isStallAlertPost(event.post)) {
          this.#emitImmediateAlert(event.boardId, "stall_alert", event.post);
        }
      }
    });
  }

  /**
   * Stops the periodic timer and unsubscribes from `SwarmStore`.
   */
  stop(): void {
    if (!this.#running) {
      return;
    }
    this.#running = false;
    if (this.#timerHandle !== null) {
      this.#scheduler.clearInterval(this.#timerHandle);
      this.#timerHandle = null;
    }
    if (this.#unsubscribe !== null) {
      this.#unsubscribe();
      this.#unsubscribe = null;
    }
  }

  /**
   * Runs one deterministic stall check across all active boards.
   */
  tick(): StallCheckResult[] {
    const results: StallCheckResult[] = [];
    for (const { boardId } of this.#store.listBoardSummaries()) {
      try {
        results.push(this.checkBoard(boardId));
      } catch (err) {
        this.#reportError(err, "monitor.tick");
      }
    }
    return results;
  }

  /**
   * Checks a single board for inactivity exceeding `stallThresholdSeconds`.
   */
  checkBoard(boardId: string): StallCheckResult {
    const board = this.#store.getBoardSummary(boardId);
    if (!board) {
      throw new WakeCarrierError(
        "BOARD_NOT_FOUND",
        `Swarm board "${boardId}" not found`,
      );
    }

    const thresholdMs = this.stallThresholdSeconds * 1000;
    const activeNonMonitorMembers = board.members
      .filter((m) => !m.archived && !m.paused && !isMonitorMember(m))
      .map((m) => m.name)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    if (board.status !== "active" || activeNonMonitorMembers.length === 0) {
      return {
        boardId,
        stalled: false,
        stalledForMs: 0,
        thresholdMs,
        activeMembers: activeNonMonitorMembers,
        alertPost: null,
      };
    }

    const now = this.#now();
    const lastPost = board.lastPost;
    const lastActivityAt =
      lastPost !== null
        ? lastPost.at
        : Math.max(...board.members.filter((m) => !m.archived).map((m) => m.joinedAt));

    const stalledForMs = Math.max(0, now - lastActivityAt);
    if (stalledForMs < thresholdMs) {
      return {
        boardId,
        stalled: false,
        stalledForMs,
        thresholdMs,
        activeMembers: activeNonMonitorMembers,
        alertPost: null,
      };
    }

    const lastSeq = lastPost?.seq ?? 0;
    const bucket = Math.floor(stalledForMs / thresholdMs);
    let alertPost: BoardPost | null = null;
    if (this.#postStallAlerts) {
      try {
        alertPost = this.#store.postMessage({
          boardId,
          from: "system",
          kind: "system",
          body: `${STALL_ALERT_PREFIX} @${MENTION_MONITOR} @${MENTION_COORDINATOR} Board "${boardId}" has had no activity for ${Math.floor(stalledForMs / 1000)}s (threshold=${this.stallThresholdSeconds}s); active members: ${activeNonMonitorMembers.join(", ")}.`,
          requestId: `stall:${boardId}:${lastSeq}:${bucket}`,
          at: now,
        });
      } catch (err) {
        this.#reportError(err, "monitor.post_stall_alert");
      }
    }

    // If postStallAlerts is false, or posting the alert failed (alertPost === null),
    // or monitor is not subscribed (manual tick), deliver the interval_stall wake directly.
    if (!this.#postStallAlerts || !this.#running || alertPost === null) {
      this.#invokeMonitorWake({
        boardId,
        reason: "interval_stall",
        at: now,
        stalledForMs,
        stalledMembers: activeNonMonitorMembers,
        triggerPost: null,
        alertPost,
      });
    }

    return {
      boardId,
      stalled: true,
      stalledForMs,
      thresholdMs,
      activeMembers: activeNonMonitorMembers,
      alertPost,
    };
  }

  #scheduleTimer(): void {
    this.#timerHandle = this.#scheduler.setInterval(() => {
      try {
        this.tick();
      } catch (err) {
        this.#reportError(err, "monitor.tick");
      }
    }, this.#activeIntervalSeconds * 1000);
  }

  #rescheduleTimer(): void {
    if (this.#timerHandle !== null) {
      this.#scheduler.clearInterval(this.#timerHandle);
      this.#timerHandle = null;
    }
    if (this.#running) {
      this.#scheduleTimer();
    }
  }

  #emitImmediateAlert(
    boardId: string,
    reason: "budget_alert" | "stall_alert",
    triggerPost: BoardPost,
  ): void {
    const board = this.#store.getBoardSummary(boardId);
    const activeMembers = board
      ? board.members
          .filter((m) => !m.archived && !m.paused && !isMonitorMember(m))
          .map((m) => m.name)
          .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      : [];

    this.#invokeMonitorWake({
      boardId,
      reason,
      at: this.#now(),
      stalledForMs: 0,
      stalledMembers: activeMembers,
      triggerPost: clonePost(triggerPost),
      alertPost: reason === "stall_alert" ? clonePost(triggerPost) : null,
    });
  }

  #invokeMonitorWake(event: MonitorWakeEvent): void {
    if (!this.#onMonitorWake) {
      return;
    }
    try {
      const res: unknown = this.#onMonitorWake(event);
      if (isPromiseLike(res)) {
        void Promise.resolve(res).catch((err: unknown) => {
          this.#reportError(err, "monitor.wake");
        });
      }
    } catch (err) {
      this.#reportError(err, "monitor.wake");
    }
  }

  #reportError(error: unknown, context: string): void {
    if (!this.#onError) {
      return;
    }
    try {
      this.#onError(error, context);
    } catch {
      // Isolate error handler failures.
    }
  }
}

export function createSwarmWakeCarrier(
  options: SwarmWakeCarrierOptions,
): SwarmWakeCarrier {
  return new SwarmWakeCarrier(options);
}

export function createSwarmStallMonitor(
  options: SwarmStallMonitorOptions,
): SwarmStallMonitor {
  return new SwarmStallMonitor(options);
}
