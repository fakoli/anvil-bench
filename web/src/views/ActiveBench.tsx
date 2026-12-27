import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type {
  BenchEvent,
  RuntimeBridgeMessage,
  RuntimeCapabilityFlags,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./ActiveBench.css";

export const DEFAULT_RUNTIME_ORIGIN = "https://bench.example.test";
export const RUNTIME_PATH_PREFIX = "/_runtime";
export const DEFAULT_RECONNECT_BASE_MS = 1000;
export const DEFAULT_RECONNECT_MAX_MS = 30000;

export interface ProvisioningStageDef {
  step: number;
  stage: string;
  label: string;
  defaultDetail: string;
}

export const PROVISIONING_STAGES: readonly ProvisioningStageDef[] = [
  {
    step: 1,
    stage: "allocating_sandbox",
    label: "Allocate isolated sandbox",
    defaultDetail: "Reserving per-user UID, port, and OpenShell namespace.",
  },
  {
    step: 2,
    stage: "creating_volume",
    label: "Prepare 16 GiB persistent volume",
    defaultDetail: "Mounting dedicated ext4 workspace volume and inode quota.",
  },
  {
    step: 3,
    stage: "mounting_toolchains",
    label: "Mount runtime image & toolchains",
    defaultDetail: "Attaching verified runtime bundle and language toolchains.",
  },
  {
    step: 4,
    stage: "attaching_capabilities",
    label: "Attach inference & memory policy",
    defaultDetail: "Wiring scoped egress proxy, router policy, and memory bank.",
  },
  {
    step: 5,
    stage: "starting_sandbox",
    label: "Start isolated runtime & health check",
    defaultDetail: "Booting runtime container and verifying loopback readiness.",
  },
  {
    step: 6,
    stage: "ready",
    label: "Ready for active session",
    defaultDetail: "Handing off to the origin-isolated runtime viewport.",
  },
] as const;

export type RuntimeConnectionState =
  | "connecting"
  | "connected"
  | "reconnecting"
  | "offline";

export interface BenchEventStreamHandlers {
  onOpen?: () => void;
  onEvent: (event: BenchEvent, eventId?: string) => void;
  onError: (error: Error) => void;
}

export interface BenchEventStreamSubscription {
  close: () => void;
}

export type BenchEventsStreamFactory = (options: {
  url: string;
  lastEventId: string | null;
  signal: AbortSignal;
  handlers: BenchEventStreamHandlers;
}) => BenchEventStreamSubscription;

export interface ActiveBenchProps {
  context: WorkspaceSlotContext;
  drawerContent?: ReactNode;
  onOpenConversation?: (id: string) => void;
  linkedPrd?: string;
  initialDrawerOpen?: boolean;
  allowedRuntimeOrigins?: string[];
  sseFactory?: BenchEventsStreamFactory;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  pendingConversationKey?: string;
  pendingWorktree?: { path: string; branch: string };
  onPendingConversationConsumed?: (conversationKey: string) => void;
  onPendingWorktreeConsumed?: (worktree: { path: string; branch: string }) => void;
}

export type EmbedUrlValidationResult =
  | { valid: true; url: string; origin: string }
  | { valid: false; reason: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

function normalizeAllowedOrigin(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("*")) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (!parsed.hostname || parsed.hostname.includes("*")) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function resolveDefaultAllowedOrigins(): string[] {
  if (typeof window !== "undefined") {
    const windowOrigin = normalizeAllowedOrigin(window.location.origin);
    if (windowOrigin) {
      return [windowOrigin];
    }
  }
  return [DEFAULT_RUNTIME_ORIGIN];
}

function isRuntimePath(pathname: string): boolean {
  return (
    pathname === RUNTIME_PATH_PREFIX ||
    pathname.startsWith(`${RUNTIME_PATH_PREFIX}/`)
  );
}

/**
 * Strictly validates runtime.ui.embed_url against an allowlist of exact HTTPS origins
 * AND the single-origin /_runtime/ path prefix.
 * Rejects http://, javascript:, data:, wildcards, userinfo credentials, cross-origin URLs,
 * and non-/_runtime/ paths fail-closed.
 */
export function validateEmbedUrl(
  rawUrl: string | undefined | null,
  allowedOrigins?: string[]
): EmbedUrlValidationResult {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { valid: false, reason: "Runtime embed URL is missing." };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, reason: "Runtime embed URL is empty." };
  }
  if (trimmed.includes("*")) {
    return {
      valid: false,
      reason: "Runtime embed URL must not contain wildcards.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: "Runtime embed URL is malformed." };
  }

  if (parsed.protocol !== "https:") {
    return {
      valid: false,
      reason: "Runtime embed URL must use the HTTPS scheme.",
    };
  }
  if (parsed.username || parsed.password) {
    return {
      valid: false,
      reason: "Runtime embed URL must not contain embedded credentials.",
    };
  }
  if (!parsed.hostname || parsed.hostname.includes("*")) {
    return { valid: false, reason: "Runtime embed URL has an invalid host." };
  }

  const effectiveAllowed =
    allowedOrigins === undefined
      ? resolveDefaultAllowedOrigins()
      : allowedOrigins;
  const normalizedAllowed = new Set(
    effectiveAllowed
      .map(normalizeAllowedOrigin)
      .filter((origin): origin is string => origin !== null)
  );
  if (normalizedAllowed.size === 0) {
    return {
      valid: false,
      reason: "No valid HTTPS runtime origins are configured.",
    };
  }

  if (!normalizedAllowed.has(parsed.origin)) {
    return {
      valid: false,
      reason: `Runtime origin ${parsed.origin} is not on the allowed origin list.`,
    };
  }

  if (!isRuntimePath(parsed.pathname)) {
    return {
      valid: false,
      reason: "Runtime embed URL must use the single-origin /_runtime/ path.",
    };
  }

  return { valid: true, url: parsed.href, origin: parsed.origin };
}

/**
 * Validates an inbound RuntimeBridgeMessage from the origin-isolated runtime iframe.
 * Returns null for any unrecognized or structurally invalid message.
 */
export function parseInboundBridgeMessage(
  data: unknown
): Extract<
  RuntimeBridgeMessage,
  { type: "runtime:ready" | "runtime:active-context" | "runtime:connection" }
> | null {
  if (!isPlainObject(data)) return null;
  const { type, payload } = data;
  if (typeof type !== "string" || !isPlainObject(payload)) return null;

  switch (type) {
    case "runtime:ready": {
      const adapter = payload.adapter;
      const version = payload.version;
      const capabilities = payload.capabilities;
      if (
        typeof adapter !== "string" ||
        !adapter.trim() ||
        typeof version !== "string" ||
        !version.trim()
      ) {
        return null;
      }
      const parsedCaps: Partial<RuntimeCapabilityFlags> = {};
      if (capabilities !== undefined) {
        if (!isPlainObject(capabilities)) return null;
        const capKeys: (keyof RuntimeCapabilityFlags)[] = [
          "embedded_viewport",
          "deep_link_conversation",
          "native_swarm_board",
          "guest_invites",
          "theme_sync",
        ];
        for (const key of capKeys) {
          if (capabilities[key] !== undefined) {
            if (typeof capabilities[key] !== "boolean") return null;
            parsedCaps[key] = capabilities[key];
          }
        }
      }
      return {
        type: "runtime:ready",
        payload: {
          adapter: adapter.trim(),
          version: version.trim(),
          capabilities: parsedCaps,
        },
      };
    }
    case "runtime:active-context": {
      const title = payload.title;
      const conversationKey = payload.conversationKey;
      if (typeof title !== "string" || typeof conversationKey !== "string") {
        return null;
      }
      return {
        type: "runtime:active-context",
        payload: {
          title: title.trim(),
          conversationKey: conversationKey.trim(),
        },
      };
    }
    case "runtime:connection": {
      const state = payload.state;
      if (
        state !== "connected" &&
        state !== "reconnecting" &&
        state !== "offline"
      ) {
        return null;
      }
      return {
        type: "runtime:connection",
        payload: { state },
      };
    }
    default:
      return null;
  }
}

export function postBridgeMessageToRuntime(
  iframe: HTMLIFrameElement | null,
  expectedOrigin: string,
  message: Extract<
    RuntimeBridgeMessage,
    {
      type:
        | "anvil:theme"
        | "anvil:open-conversation"
        | "anvil:focus-worktree";
    }
  >
): boolean {
  if (!iframe?.contentWindow) return false;
  const safeOrigin = normalizeAllowedOrigin(expectedOrigin);
  if (!safeOrigin) return false;
  iframe.contentWindow.postMessage(message, safeOrigin);
  return true;
}

export function parseBenchEventPayload(
  rawData: string,
  fallbackEvent = "provisioning_progress"
): BenchEvent | null {
  try {
    const parsed = JSON.parse(rawData) as unknown;
    if (!isPlainObject(parsed)) return null;
    if (
      typeof parsed.stage !== "string" ||
      typeof parsed.step !== "number" ||
      !Number.isFinite(parsed.step) ||
      typeof parsed.total_steps !== "number" ||
      !Number.isFinite(parsed.total_steps) ||
      parsed.total_steps <= 0
    ) {
      return null;
    }
    const resolvedEvent =
      typeof parsed.event === "string" && parsed.event.trim()
        ? parsed.event.trim()
        : fallbackEvent.trim() || "provisioning_progress";
    return {
      event: resolvedEvent,
      sandbox_id:
        typeof parsed.sandbox_id === "string" ? parsed.sandbox_id.trim() : "",
      stage: parsed.stage.trim(),
      step: Math.max(0, Math.floor(parsed.step)),
      total_steps: Math.floor(parsed.total_steps),
      message: typeof parsed.message === "string" ? parsed.message : "",
    };
  } catch {
    return null;
  }
}

/**
 * Default fetch-based SSE reader supporting Last-Event-ID on reconnect,
 * credentials: "same-origin", and clean AbortSignal cancellation.
 */
export function createFetchBenchEventStream(
  fetchImpl: typeof fetch = (...args) => fetch(...args)
): BenchEventsStreamFactory {
  return ({ url, lastEventId, signal, handlers }) => {
    const localController = new AbortController();
    const onParentAbort = () => localController.abort();
    if (signal.aborted) {
      localController.abort();
    } else {
      signal.addEventListener("abort", onParentAbort, { once: true });
    }

    const headers = new Headers({
      Accept: "text/event-stream",
    });
    if (lastEventId) {
      headers.set("Last-Event-ID", lastEventId);
    }

    void (async () => {
      try {
        const response = await fetchImpl(url, {
          method: "GET",
          headers,
          credentials: "same-origin",
          cache: "no-store",
          signal: localController.signal,
        });

        if (!response.ok) {
          throw new Error(`Provisioning stream returned HTTP ${response.status}.`);
        }
        if (!response.body) {
          throw new Error("Provisioning stream returned an empty response body.");
        }

        handlers.onOpen?.();

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let currentId: string | undefined;
        let currentEvent = "provisioning_progress";
        let dataLines: string[] = [];

        const flushFrame = () => {
          if (dataLines.length === 0) {
            currentEvent = "provisioning_progress";
            return;
          }
          const rawData = dataLines.join("\n");
          dataLines = [];
          const evt = parseBenchEventPayload(rawData, currentEvent);
          if (evt) {
            handlers.onEvent(evt, currentId);
          }
          currentEvent = "provisioning_progress";
        };

        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            flushFrame();
            if (!localController.signal.aborted) {
              handlers.onError(new Error("Provisioning stream ended early."));
            }
            break;
          }

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split(/\r?\n/);
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (line === "") {
              flushFrame();
              continue;
            }
            if (line.startsWith(":")) {
              // SSE keepalive comment
              continue;
            }
            const colonIdx = line.indexOf(":");
            const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
            const rawValue = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
            const valueStr = rawValue.startsWith(" ")
              ? rawValue.slice(1)
              : rawValue;

            if (field === "id") {
              currentId = valueStr;
            } else if (field === "event") {
              currentEvent = valueStr || "provisioning_progress";
            } else if (field === "data") {
              dataLines.push(valueStr);
            }
          }
        }
      } catch (err) {
        if (localController.signal.aborted) return;
        handlers.onError(
          err instanceof Error
            ? err
            : new Error("Provisioning stream disconnected.")
        );
      }
    })();

    return {
      close: () => {
        signal.removeEventListener("abort", onParentAbort);
        localController.abort();
      },
    };
  };
}

function resolveStageStep(stage?: string): number {
  if (!stage) return 0;
  const normalized = stage.trim().toLowerCase();
  const match = PROVISIONING_STAGES.find((item) => item.stage === normalized);
  return match ? match.step : 0;
}

function formatElapsed(seconds: number): string {
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function formatBytesGiB(bytes: number): string {
  return (bytes / (1024 * 1024 * 1024)).toFixed(1);
}

function toBridgeTheme(theme: WorkspaceSlotContext["theme"]): "vellum" | "night" {
  return theme === "dark" ? "night" : "vellum";
}

function isReadyStatus(status?: string | null): boolean {
  const normalized = (status ?? "").trim().toLowerCase();
  return normalized === "ready" || normalized === "running";
}

function isErrorStatus(status?: string | null): boolean {
  const normalized = (status ?? "").trim().toLowerCase();
  return (
    normalized === "error" ||
    normalized === "failed" ||
    normalized === "degraded"
  );
}

export function ActiveBench({
  context,
  drawerContent,
  onOpenConversation,
  linkedPrd,
  initialDrawerOpen = false,
  allowedRuntimeOrigins,
  sseFactory,
  reconnectBaseMs = DEFAULT_RECONNECT_BASE_MS,
  reconnectMaxMs = DEFAULT_RECONNECT_MAX_MS,
  pendingConversationKey,
  pendingWorktree,
  onPendingConversationConsumed,
  onPendingWorktreeConsumed,
}: ActiveBenchProps) {
  const { bench, benches, activeBenchId, theme, api, navigate, refreshBench } =
    context;

  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const drawerToggleRef = useRef<HTMLButtonElement | null>(null);
  const lastEventIdRef = useRef<string | null>(null);
  const reconnectAttemptRef = useRef<number>(0);
  const refreshTriggeredRef = useRef<boolean>(false);

  const [drawerOpen, setDrawerOpen] = useState<boolean>(initialDrawerOpen);
  const [streamGeneration, setStreamGeneration] = useState<number>(0);
  const [localReadyState, setLocalReadyState] = useState<{
    sandboxId: string;
    status: string;
  } | null>(null);
  const [currentStep, setCurrentStep] = useState<number>(() =>
    resolveStageStep(bench?.provisioning_stage)
  );
  const [stageMessages, setStageMessages] = useState<Record<number, string>>(
    {}
  );
  const [streamError, setStreamError] = useState<string | null>(null);
  const [nextRetrySeconds, setNextRetrySeconds] = useState<number | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState<number>(0);

  // Dynamic runtime state driven by origin-pinned postMessage bridge
  const [runtimeReadyInfo, setRuntimeReadyInfo] = useState<{
    runtimeKey: string;
    adapter: string;
    version: string;
    capabilities: Partial<RuntimeCapabilityFlags>;
  } | null>(null);
  const [activeContext, setActiveContext] = useState<{
    title: string;
    conversationKey: string;
  } | null>(null);
  const [connectionState, setConnectionState] =
    useState<RuntimeConnectionState>("connecting");

  // Live activity pulse samples (0..1) driven by runtime bridge & SSE events
  const [pulseSamples, setPulseSamples] = useState<number[]>(() => [
    0, 0, 0, 0, 0, 0, 0, 0,
  ]);
  const [pulseEventCount, setPulseEventCount] = useState<number>(0);

  const recordPulseActivity = useCallback((intensity: number) => {
    const clamped = Math.max(0, Math.min(1, intensity));
    setPulseSamples((prev) => [...prev.slice(1), clamped]);
    setPulseEventCount((prev) => prev + 1);
  }, []);

  const defaultSseFactory = useMemo(() => createFetchBenchEventStream(), []);
  const effectiveSseFactory = sseFactory ?? defaultSseFactory;

  const sandboxId = bench?.sandbox_id ?? null;
  const normalizedBenchStatus = (bench?.status ?? "").trim().toLowerCase();
  const normalizedBenchStatusRef = useRef<string>(normalizedBenchStatus);
  normalizedBenchStatusRef.current = normalizedBenchStatus;
  const benchStatusReady = isReadyStatus(bench?.status);
  const prevBenchStatusRef = useRef<string>(normalizedBenchStatus);
  const localReady =
    localReadyState !== null &&
    sandboxId !== null &&
    localReadyState.sandboxId === sandboxId &&
    localReadyState.status === normalizedBenchStatus;
  const effectiveReady = benchStatusReady || localReady;

  // Strict HTTPS origin validation for embedded viewport
  const embedValidation = useMemo(
    () => validateEmbedUrl(bench?.runtime?.ui?.embed_url, allowedRuntimeOrigins),
    [bench?.runtime?.ui?.embed_url, allowedRuntimeOrigins]
  );

  const expectedRuntimeOrigin = embedValidation.valid
    ? embedValidation.origin
    : null;
  const validatedEmbedUrl = embedValidation.valid ? embedValidation.url : null;

  const viewportMounted = Boolean(
    bench &&
      effectiveReady &&
      embedValidation.valid &&
      bench.runtime?.ui?.capabilities?.embedded_viewport !== false
  );

  const currentRuntimeKey = useMemo(
    () =>
      [sandboxId ?? "", bench?.runtime?.adapter ?? "", validatedEmbedUrl ?? ""].join(
        "::"
      ),
    [sandboxId, bench?.runtime?.adapter, validatedEmbedUrl]
  );

  const activeRuntimeReady =
    viewportMounted && runtimeReadyInfo?.runtimeKey === currentRuntimeKey
      ? runtimeReadyInfo
      : null;

  const effectiveCapabilities = useMemo<RuntimeCapabilityFlags>(() => {
    const staticCaps = bench?.runtime?.ui?.capabilities;
    const liveCaps = activeRuntimeReady?.capabilities;
    return {
      embedded_viewport:
        liveCaps?.embedded_viewport ?? staticCaps?.embedded_viewport ?? true,
      deep_link_conversation:
        liveCaps?.deep_link_conversation ??
        staticCaps?.deep_link_conversation ??
        true,
      native_swarm_board:
        liveCaps?.native_swarm_board ?? staticCaps?.native_swarm_board ?? true,
      guest_invites:
        liveCaps?.guest_invites ?? staticCaps?.guest_invites ?? true,
      theme_sync:
        liveCaps?.theme_sync ?? staticCaps?.theme_sync ?? true,
    };
  }, [bench?.runtime?.ui?.capabilities, activeRuntimeReady?.capabilities]);

  const resetProvisioningState = useCallback((initialStage?: string) => {
    lastEventIdRef.current = null;
    reconnectAttemptRef.current = 0;
    refreshTriggeredRef.current = false;
    setLocalReadyState(null);
    setCurrentStep(resolveStageStep(initialStage));
    setStageMessages({});
    setStreamError(null);
    setNextRetrySeconds(null);
    setElapsedSeconds(0);
    setPulseSamples([0, 0, 0, 0, 0, 0, 0, 0]);
    setPulseEventCount(0);
  }, []);

  // Reset provisioning state when switching to a different sandboxId
  useEffect(() => {
    prevBenchStatusRef.current = normalizedBenchStatus;
    resetProvisioningState(bench?.provisioning_stage);
    // Intentionally keyed only on sandboxId so prop refreshes do not wipe SSE state
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandboxId, resetProvisioningState]);

  // Clear localReadyState once backend status catches up to ready; reset provisioning
  // state on same-sandbox status transitions to non-ready (including direct
  // provisioning+localReady -> upgrading/error without an intervening ready snapshot).
  useEffect(() => {
    const prevStatus = prevBenchStatusRef.current;
    prevBenchStatusRef.current = normalizedBenchStatus;

    if (benchStatusReady) {
      if (localReadyState !== null) {
        setLocalReadyState(null);
      }
      return;
    }

    if (
      normalizedBenchStatus !== prevStatus &&
      (isReadyStatus(prevStatus) || localReadyState !== null)
    ) {
      resetProvisioningState(bench?.provisioning_stage);
    }
  }, [
    normalizedBenchStatus,
    benchStatusReady,
    localReadyState,
    bench?.provisioning_stage,
    resetProvisioningState,
  ]);

  // Monotonically advance step if prop refreshes report a later provisioning_stage
  useEffect(() => {
    const stageStep = resolveStageStep(bench?.provisioning_stage);
    if (stageStep > 0) {
      setCurrentStep((prev) => Math.max(prev, stageStep));
    }
  }, [bench?.provisioning_stage]);

  // Reset runtime bridge state whenever sandbox/adapter/URL changes or viewport unmounts
  useEffect(() => {
    setRuntimeReadyInfo(null);
    setActiveContext(null);
    setConnectionState("connecting");
  }, [currentRuntimeKey, viewportMounted]);

  // Resolve active owner label dynamically (supports guest sessions)
  const activeBenchOwner = useMemo(() => {
    if (benches && activeBenchId) {
      const found = [...benches.owned, ...benches.invited].find(
        (item) => item.sandbox_id === activeBenchId
      );
      if (found) {
        return `@${found.owner_username}`;
      }
    }
    if (bench?.username) {
      return `@${bench.username}`;
    }
    return "Connecting…";
  }, [benches, activeBenchId, bench?.username]);

  // Dynamic runtime adapter label — NEVER hardcoded to any specific runtime brand
  const runtimeDisplayName = useMemo(() => {
    if (
      activeRuntimeReady?.adapter &&
      bench?.runtime?.adapter &&
      activeRuntimeReady.adapter !== bench.runtime.adapter
    ) {
      return activeRuntimeReady.adapter;
    }
    const uiName = bench?.runtime?.ui?.display_name?.trim();
    if (uiName) return uiName;
    if (activeRuntimeReady?.adapter) return activeRuntimeReady.adapter;
    if (bench?.runtime?.adapter) return bench.runtime.adapter;
    return "Connecting…";
  }, [
    bench?.runtime?.ui?.display_name,
    bench?.runtime?.adapter,
    activeRuntimeReady?.adapter,
  ]);

  const runtimeVersion = useMemo(() => {
    if (activeRuntimeReady?.version) return activeRuntimeReady.version;
    if (bench?.runtime?.ui?.version) return bench.runtime.ui.version;
    if (bench?.runtime?.version) return bench.runtime.version;
    return "";
  }, [
    activeRuntimeReady?.version,
    bench?.runtime?.ui?.version,
    bench?.runtime?.version,
  ]);

  const sendThemeToRuntime = useCallback(
    (nextTheme: WorkspaceSlotContext["theme"]) => {
      if (!expectedRuntimeOrigin || !effectiveCapabilities.theme_sync) return;
      postBridgeMessageToRuntime(iframeRef.current, expectedRuntimeOrigin, {
        type: "anvil:theme",
        payload: { theme: toBridgeTheme(nextTheme) },
      });
    },
    [expectedRuntimeOrigin, effectiveCapabilities.theme_sync]
  );

  const sendOpenConversation = useCallback(
    (conversationKey: string): boolean => {
      if (!effectiveCapabilities.deep_link_conversation) return false;
      const trimmed = conversationKey.trim();
      if (!trimmed || !expectedRuntimeOrigin) return false;
      const posted = postBridgeMessageToRuntime(
        iframeRef.current,
        expectedRuntimeOrigin,
        {
          type: "anvil:open-conversation",
          payload: { conversationKey: trimmed },
        }
      );
      if (posted) {
        onOpenConversation?.(trimmed);
      }
      return posted;
    },
    [
      effectiveCapabilities.deep_link_conversation,
      expectedRuntimeOrigin,
      onOpenConversation,
    ]
  );

  const sendFocusWorktree = useCallback(
    (path: string, branch: string): boolean => {
      if (!expectedRuntimeOrigin) return false;
      return postBridgeMessageToRuntime(
        iframeRef.current,
        expectedRuntimeOrigin,
        {
          type: "anvil:focus-worktree",
          payload: { path, branch },
        }
      );
    },
    [expectedRuntimeOrigin]
  );

  // Sync anvil:theme whenever theme changes on an active embedded viewport
  useEffect(() => {
    if (
      !effectiveReady ||
      !embedValidation.valid ||
      !effectiveCapabilities.theme_sync
    ) {
      return;
    }
    sendThemeToRuntime(theme);
  }, [
    effectiveReady,
    embedValidation.valid,
    effectiveCapabilities.theme_sync,
    theme,
    sendThemeToRuntime,
  ]);

  // Queue & replay pending conversation / worktree deep-link requests once runtime:ready arrives
  useEffect(() => {
    if (
      !effectiveReady ||
      !embedValidation.valid ||
      !activeRuntimeReady ||
      !pendingConversationKey ||
      !effectiveCapabilities.deep_link_conversation
    ) {
      return;
    }
    if (sendOpenConversation(pendingConversationKey)) {
      onPendingConversationConsumed?.(pendingConversationKey);
    }
  }, [
    effectiveReady,
    embedValidation.valid,
    activeRuntimeReady,
    pendingConversationKey,
    effectiveCapabilities.deep_link_conversation,
    sendOpenConversation,
    onPendingConversationConsumed,
  ]);

  useEffect(() => {
    if (
      !effectiveReady ||
      !embedValidation.valid ||
      !activeRuntimeReady ||
      !pendingWorktree
    ) {
      return;
    }
    if (sendFocusWorktree(pendingWorktree.path, pendingWorktree.branch)) {
      onPendingWorktreeConsumed?.(pendingWorktree);
    }
  }, [
    effectiveReady,
    embedValidation.valid,
    activeRuntimeReady,
    pendingWorktree,
    sendFocusWorktree,
    onPendingWorktreeConsumed,
  ]);

  // Origin-pinned inbound window.postMessage listener
  useEffect(() => {
    if (!effectiveReady || !expectedRuntimeOrigin) return;

    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== expectedRuntimeOrigin) {
        return;
      }
      const iframeWindow = iframeRef.current?.contentWindow;
      if (!iframeWindow || event.source !== iframeWindow) {
        return;
      }

      const parsed = parseInboundBridgeMessage(event.data);
      if (!parsed) {
        return;
      }

      switch (parsed.type) {
        case "runtime:ready": {
          setRuntimeReadyInfo({
            runtimeKey: currentRuntimeKey,
            ...parsed.payload,
          });
          setConnectionState("connected");
          recordPulseActivity(0.9);
          const allowThemeSync =
            parsed.payload.capabilities.theme_sync ??
            bench?.runtime?.ui?.capabilities?.theme_sync ??
            true;
          if (allowThemeSync) {
            postBridgeMessageToRuntime(iframeRef.current, expectedRuntimeOrigin, {
              type: "anvil:theme",
              payload: { theme: toBridgeTheme(theme) },
            });
          }
          break;
        }
        case "runtime:active-context":
          setActiveContext(parsed.payload);
          recordPulseActivity(0.75);
          break;
        case "runtime:connection":
          setConnectionState(parsed.payload.state);
          recordPulseActivity(
            parsed.payload.state === "connected"
              ? 0.65
              : parsed.payload.state === "reconnecting"
                ? 0.35
                : 0.15
          );
          break;
      }
    };

    window.addEventListener("message", handleMessage);
    return () => window.removeEventListener("message", handleMessage);
  }, [
    effectiveReady,
    expectedRuntimeOrigin,
    currentRuntimeKey,
    bench?.runtime?.ui?.capabilities?.theme_sync,
    recordPulseActivity,
    theme,
  ]);

  // Close right drawer on Escape key and restore focus to toggle button
  useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setDrawerOpen(false);
        drawerToggleRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawerOpen]);

  // Elapsed provisioning timer while not ready
  useEffect(() => {
    if (!sandboxId || effectiveReady) return;
    const intervalId = window.setInterval(() => {
      setElapsedSeconds((prev) => prev + 1);
    }, 1000);
    return () => window.clearInterval(intervalId);
  }, [sandboxId, effectiveReady]);

  // Live 6-step SSE provisioning stream with Last-Event-ID and capped exponential backoff
  useEffect(() => {
    if (!sandboxId || effectiveReady) return;

    let disposed = false;
    let retryTimer: number | null = null;
    let activeSub: BenchEventStreamSubscription | null = null;
    let activeController: AbortController | null = null;

    const connect = () => {
      if (disposed) return;

      activeController = new AbortController();
      const url = api.benchEventsUrl(activeBenchId);

      activeSub = effectiveSseFactory({
        url,
        lastEventId: lastEventIdRef.current,
        signal: activeController.signal,
        handlers: {
          onOpen: () => {
            if (disposed) return;
            setStreamError(null);
            setNextRetrySeconds(null);
          },
          onEvent: (evt, eventId) => {
            if (disposed) return;
            if (!evt.sandbox_id || evt.sandbox_id !== sandboxId) {
              return;
            }

            const stageLower = evt.stage.toLowerCase();
            const eventLower = evt.event.toLowerCase();
            const isErrorEvent =
              stageLower === "error" || eventLower === "provisioning_error";
            const isExplicitReady =
              stageLower === "ready" || eventLower === "bench_ready";
            const hasValidTotal =
              Number.isFinite(evt.total_steps) && evt.total_steps > 0;

            if (!isErrorEvent && !isExplicitReady && !hasValidTotal) {
              return;
            }

            if (eventId) {
              lastEventIdRef.current = eventId;
            }
            reconnectAttemptRef.current = 0;
            setStreamError(null);
            setNextRetrySeconds(null);

            const resolvedStep =
              evt.step > 0 ? evt.step : resolveStageStep(evt.stage);

            if (isErrorEvent) {
              recordPulseActivity(0.95);
              setStreamError(
                evt.message ||
                  "Provisioning reported an error. Retry connection or return to Benches."
              );
              return;
            }

            recordPulseActivity(
              isExplicitReady
                ? 1
                : Math.max(
                    0.25,
                    Math.min(0.95, resolvedStep / Math.max(1, evt.total_steps))
                  )
            );

            if (resolvedStep > 0) {
              setCurrentStep((prev) => Math.max(prev, resolvedStep));
              if (evt.message) {
                setStageMessages((prev) => ({
                  ...prev,
                  [resolvedStep]: evt.message,
                }));
              }
            }

            const isTerminalReady =
              isExplicitReady ||
              (hasValidTotal &&
                evt.total_steps >= PROVISIONING_STAGES.length &&
                resolvedStep >= evt.total_steps);

            if (isTerminalReady) {
              setCurrentStep(PROVISIONING_STAGES.length);
              setLocalReadyState({
                sandboxId,
                status: normalizedBenchStatusRef.current,
              });
              activeSub?.close();
              activeController?.abort();
              if (!refreshTriggeredRef.current) {
                refreshTriggeredRef.current = true;
                void refreshBench();
              }
            }
          },
          onError: (err) => {
            if (disposed) return;
            const attempt = reconnectAttemptRef.current;
            const delayMs = Math.min(
              reconnectMaxMs,
              reconnectBaseMs * Math.pow(2, attempt)
            );
            reconnectAttemptRef.current = attempt + 1;
            const delaySec = Math.max(1, Math.ceil(delayMs / 1000));
            setStreamError(
              err.message ||
                "Lost connection to live provisioning updates. Reconnecting automatically."
            );
            setNextRetrySeconds(delaySec);

            retryTimer = window.setTimeout(() => {
              if (!disposed) {
                connect();
              }
            }, delayMs);
          },
        },
      });
    };

    connect();

    return () => {
      disposed = true;
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
      }
      activeSub?.close();
      activeController?.abort();
    };
  }, [
    api,
    activeBenchId,
    sandboxId,
    effectiveReady,
    effectiveSseFactory,
    reconnectBaseMs,
    reconnectMaxMs,
    recordPulseActivity,
    refreshBench,
    streamGeneration,
  ]);

  const handleRetryConnection = useCallback(() => {
    reconnectAttemptRef.current = 0;
    setStreamError(null);
    setNextRetrySeconds(null);
    setStreamGeneration((prev) => prev + 1);
  }, []);

  const viewportStateLabel = useMemo(() => {
    if (!bench) return "Loading";
    if (!effectiveReady) {
      if (streamError || isErrorStatus(bench.status)) return "Degraded";
      return bench.status.toLowerCase() === "upgrading"
        ? "Upgrading"
        : "Provisioning";
    }
    if (!embedValidation.valid) return "Blocked";
    if (!effectiveCapabilities.embedded_viewport) {
      return "Headless";
    }
    switch (connectionState) {
      case "connected":
        return "Connected";
      case "reconnecting":
        return "Reconnecting";
      case "offline":
        return "Offline";
      default:
        return "Ready";
    }
  }, [
    bench,
    effectiveReady,
    streamError,
    embedValidation.valid,
    effectiveCapabilities.embedded_viewport,
    connectionState,
  ]);

  const viewportStampClass = useMemo(() => {
    if (
      viewportStateLabel === "Blocked" ||
      viewportStateLabel === "Offline" ||
      viewportStateLabel === "Degraded"
    ) {
      return "stamp stamp-red";
    }
    if (
      viewportStateLabel === "Provisioning" ||
      viewportStateLabel === "Upgrading" ||
      viewportStateLabel === "Reconnecting" ||
      viewportStateLabel === "Loading"
    ) {
      return "stamp stamp-amber";
    }
    return "stamp";
  }, [viewportStateLabel]);

  const pulseTone = useMemo(() => {
    if (
      viewportStateLabel === "Blocked" ||
      viewportStateLabel === "Offline" ||
      viewportStateLabel === "Degraded"
    ) {
      return "red";
    }
    if (
      viewportStateLabel === "Provisioning" ||
      viewportStateLabel === "Upgrading" ||
      viewportStateLabel === "Reconnecting"
    ) {
      return "amber";
    }
    if (viewportStateLabel === "Loading") return "muted";
    return "teal";
  }, [viewportStateLabel]);

  const pulsePolylinePoints = useMemo(() => {
    const count = pulseSamples.length;
    if (count === 0) return "2,14 62,14";
    return pulseSamples
      .map((sample, idx) => {
        const x = Math.round(2 + (idx / Math.max(1, count - 1)) * 60);
        const y = Math.round(14 - sample * 10);
        return `${x},${y}`;
      })
      .join(" ");
  }, [pulseSamples]);

  const progressPercent = Math.min(
    100,
    Math.round((currentStep / PROVISIONING_STAGES.length) * 100)
  );

  const activeStageDef =
    PROVISIONING_STAGES[
      Math.min(
        Math.max(0, currentStep - 1),
        PROVISIONING_STAGES.length - 1
      )
    ];

  return (
    <div className="active-bench" data-testid="active-bench-view">
      {/* Architectural Title-Block Strip */}
      <header
        className="title-block ab-title-block"
        aria-label="Active Bench title block"
      >
        <div className="tb-cell">
          <span className="tb-k">Bench / Owner</span>
          <span className="tb-v" data-testid="tb-bench-owner">
            <span>{activeBenchOwner}</span>
            {bench?.sandbox_id && (
              <span className="mono-muted">{bench.sandbox_id}</span>
            )}
          </span>
        </div>

        <div className="tb-cell">
          <span className="tb-k">Runtime Adapter</span>
          <span className="tb-v" data-testid="tb-runtime-adapter">
            <span>{runtimeDisplayName}</span>
            {runtimeVersion && (
              <span className="mono-muted tabular">{runtimeVersion}</span>
            )}
          </span>
        </div>

        <div className="tb-cell">
          <span className="tb-k">Linked PRD</span>
          <span className="tb-v" data-testid="tb-linked-prd">
            <span className="tb-v-mono">{linkedPrd ?? "None"}</span>
            {effectiveCapabilities.native_swarm_board ? (
              <button
                type="button"
                className="ab-link-btn"
                onClick={() => navigate("swarm")}
              >
                Swarm
              </button>
            ) : (
              <span
                className="mono-muted"
                data-testid="cap-notice-swarm-board"
              >
                Swarm unavailable
              </span>
            )}
          </span>
        </div>

        <div className="tb-cell">
          <span className="tb-k">Viewport State</span>
          <span className="tb-v" data-testid="tb-viewport-state">
            <span className={viewportStampClass}>{viewportStateLabel}</span>
            {activeContext?.title && (
              <span className="mono-muted" data-testid="tb-active-context">
                {activeContext.title}
              </span>
            )}
          </span>
        </div>

        <div className="tb-cell ab-pulse-cell">
          <div className="ab-pulse-wrap">
            <div>
              <span className="tb-k">Activity Pulse</span>
              <svg
                className="ab-pulse-svg"
                viewBox="0 0 64 22"
                role="img"
                data-testid="activity-pulse-svg"
                data-pulse-events={pulseEventCount}
                aria-label={`Activity pulse: ${viewportStateLabel} (${pulseEventCount} live events)`}
              >
                <line
                  className="ab-pulse-track"
                  x1="0"
                  y1="11"
                  x2="64"
                  y2="11"
                />
                <polyline
                  className={`ab-pulse-line ${pulseTone}`}
                  points={pulsePolylinePoints}
                />
              </svg>
            </div>
          </div>

          <button
            ref={drawerToggleRef}
            type="button"
            className="btn ab-drawer-toggle"
            aria-expanded={drawerOpen}
            aria-controls="active-bench-drawer"
            onClick={() => setDrawerOpen((prev) => !prev)}
          >
            {drawerOpen ? "Hide Drawer" : "State & Swarm"}
          </button>
        </div>
      </header>

      {/* Main Workspace Split: Runtime Viewport / Provisioning + Right Drawer */}
      <div className={`ab-split${drawerOpen ? " drawer-open" : ""}`}>
        <div className="ab-runtime-col">
          {!bench ? (
            <section className="ab-provisioning-wrap" aria-live="polite">
              <div className="ab-provisioning-card">
                <div className="ab-prov-head">
                  <div>
                    <h1>Connecting to your bench</h1>
                    <p className="ab-prov-sub">
                      Loading bench status and runtime capabilities from the
                      Control API.
                    </p>
                  </div>
                  <span className="stamp stamp-amber">Loading</span>
                </div>
                <div className="ab-prov-actions">
                  <div className="ab-action-group">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => void refreshBench()}
                    >
                      Retry connection
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => navigate("benches")}
                    >
                      Back to Benches
                    </button>
                  </div>
                </div>
              </div>
            </section>
          ) : !effectiveReady ? (
            <section
              className="ab-provisioning-wrap"
              aria-label="Bench provisioning progress"
            >
              <div className="ab-provisioning-card">
                <div className="ab-prov-head">
                  <div>
                    <h1>
                      {bench.status.toLowerCase() === "upgrading"
                        ? "Upgrading your bench runtime"
                        : "Preparing your Active Bench"}
                    </h1>
                    <p className="ab-prov-sub">
                      Live 6-step provisioning stream for{" "}
                      <span className="mono">{bench.sandbox_id}</span>. Your
                      session will open automatically once ready.
                    </p>
                  </div>
                  <div className="ab-prov-meta">
                    <span className="ab-elapsed" data-testid="prov-elapsed">
                      {formatElapsed(elapsedSeconds)}
                    </span>
                    <span
                      className={
                        streamError || isErrorStatus(bench.status)
                          ? "stamp stamp-red"
                          : "stamp stamp-amber"
                      }
                    >
                      {streamError || isErrorStatus(bench.status)
                        ? "Degraded"
                        : `Step ${Math.min(currentStep || 1, 6)} / 6`}
                    </span>
                  </div>
                </div>

                <div
                  className={`meter${streamError ? " danger" : ""}`}
                  role="progressbar"
                  aria-label="Provisioning progress"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={progressPercent}
                >
                  <span style={{ width: `${progressPercent}%` }} />
                </div>

                <div className="sr-only" aria-live="polite">
                  {streamError
                    ? streamError
                    : `Step ${Math.max(1, currentStep)} of 6: ${activeStageDef.label}`}
                </div>

                {streamError && (
                  <div className="inline-alert error" role="alert">
                    <strong>Provisioning stream interrupted:</strong>{" "}
                    {streamError}
                    {nextRetrySeconds !== null && (
                      <span>
                        {" "}
                        Retrying automatically in {nextRetrySeconds}s.
                      </span>
                    )}
                  </div>
                )}

                <ol className="ab-steps" data-testid="provisioning-steps">
                  {PROVISIONING_STAGES.map((stage) => {
                    const isDone = currentStep > stage.step;
                    const isActive =
                      !isDone &&
                      (currentStep === stage.step ||
                        (currentStep === 0 && stage.step === 1));
                    const isError = isActive && Boolean(streamError);
                    const stepClass = isError
                      ? "ab-step is-error"
                      : isDone
                        ? "ab-step is-done"
                        : isActive
                          ? "ab-step is-active"
                          : "ab-step";
                    const detail =
                      stageMessages[stage.step] ?? stage.defaultDetail;

                    return (
                      <li
                        key={stage.stage}
                        className={stepClass}
                        data-stage={stage.stage}
                        data-state={
                          isError
                            ? "error"
                            : isDone
                              ? "done"
                              : isActive
                                ? "active"
                                : "pending"
                        }
                      >
                        <span className="ab-step-index" aria-hidden="true">
                          {isDone ? "✓" : stage.step}
                        </span>
                        <div className="ab-step-body">
                          <span className="ab-step-label">{stage.label}</span>
                          <span className="ab-step-detail">{detail}</span>
                        </div>
                        <span
                          className={`ab-step-stamp ${
                            isError
                              ? "stamp stamp-red"
                              : isDone
                                ? "stamp"
                                : isActive
                                  ? "stamp stamp-amber"
                                  : "stamp stamp-muted"
                          }`}
                        >
                          {isError
                            ? "Retry"
                            : isDone
                              ? "Done"
                              : isActive
                                ? "Working"
                                : "Pending"}
                        </span>
                      </li>
                    );
                  })}
                </ol>

                <div className="ab-prov-actions">
                  <span className="mono-muted">
                    Stream: {api.benchEventsUrl(activeBenchId)}
                  </span>
                  <div className="ab-action-group">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={handleRetryConnection}
                    >
                      Retry connection
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => navigate("benches")}
                    >
                      Back to Benches
                    </button>
                  </div>
                </div>
              </div>
            </section>
          ) : !embedValidation.valid ? (
            <section className="ab-blocked-wrap" role="alert">
              <div className="ab-blocked-card">
                <div className="ab-prov-head">
                  <div>
                    <h1>Embedded runtime viewport blocked</h1>
                    <p className="ab-prov-sub">
                      Anvil Bench refused to frame an untrusted runtime origin.
                    </p>
                  </div>
                  <span className="stamp stamp-red">Blocked</span>
                </div>
                <div className="inline-alert error">
                  {embedValidation.reason}
                </div>
                <div className="ab-prov-actions">
                  <div className="ab-action-group">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => void refreshBench()}
                    >
                      Retry connection
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => navigate("benches")}
                    >
                      Back to Benches
                    </button>
                  </div>
                </div>
              </div>
            </section>
          ) : !effectiveCapabilities.embedded_viewport ? (
            <section className="ab-blocked-wrap">
              <div className="ab-blocked-card">
                <div className="ab-prov-head">
                  <div>
                    <h1>Embedded viewport disabled by runtime</h1>
                    <p className="ab-prov-sub">
                      {runtimeDisplayName} does not advertise an embedded web
                      viewport for this bench.
                    </p>
                  </div>
                  <span className="stamp stamp-muted">Headless</span>
                </div>
                <div className="ab-prov-actions">
                  <div className="ab-action-group">
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() => navigate("capabilities")}
                    >
                      Open CLI &amp; SSH
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => navigate("benches")}
                    >
                      Back to Benches
                    </button>
                  </div>
                </div>
              </div>
            </section>
          ) : (
            <div className="ab-viewport-wrap">
              {pendingConversationKey &&
                !effectiveCapabilities.deep_link_conversation && (
                  <div
                    className="inline-alert warn"
                    role="status"
                    data-testid="cap-notice-deep-link"
                  >
                    Conversation deep links are not supported by{" "}
                    {runtimeDisplayName}. Open conversation{" "}
                    <code className="mono">{pendingConversationKey}</code>{" "}
                    directly inside the runtime viewport.
                  </div>
                )}
              <iframe
                key={currentRuntimeKey}
                ref={iframeRef}
                className="ab-iframe"
                data-anvil-runtime="true"
                src={embedValidation.url}
                title={`${runtimeDisplayName} runtime viewport`}
                sandbox="allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-modals allow-popups-to-escape-sandbox"
                allow="clipboard-read; clipboard-write"
                referrerPolicy="no-referrer"
                onLoad={() => sendThemeToRuntime(theme)}
              />
              <footer className="ab-status-bar">
                <div className="ab-status-group">
                  <span>Origin: {embedValidation.origin}</span>
                  <span>
                    Theme:{" "}
                    {theme === "dark" ? "Blueprint Night" : "Vellum Drafting"}
                    {!effectiveCapabilities.theme_sync
                      ? " (sync disabled)"
                      : ""}
                  </span>
                </div>
                <div className="ab-status-group">
                  {activeContext?.conversationKey && (
                    <span>Session: {activeContext.conversationKey}</span>
                  )}
                  <span>
                    Volume: {formatBytesGiB(bench.storage.used_bytes)} /{" "}
                    {formatBytesGiB(bench.storage.limit_bytes)} GiB
                  </span>
                </div>
              </footer>
            </div>
          )}
        </div>

        {/* Toggleable Right State & Swarm Drawer */}
        {drawerOpen && (
          <>
            <div
              className="ab-drawer-backdrop"
              aria-hidden="true"
              onClick={() => {
                setDrawerOpen(false);
                drawerToggleRef.current?.focus();
              }}
            />
            <aside
              id="active-bench-drawer"
              className="ab-drawer"
              aria-label="State and Swarm drawer"
            >
              <div className="ab-drawer-head">
                <h2>State &amp; Swarm</h2>
                <button
                  type="button"
                  className="ab-drawer-close"
                  aria-label="Close State and Swarm drawer"
                  onClick={() => {
                    setDrawerOpen(false);
                    drawerToggleRef.current?.focus();
                  }}
                >
                  Close
                </button>
              </div>
              <div className="ab-drawer-body">
                {drawerContent ?? (
                  <>
                    <section className="ab-drawer-section">
                      <h3>Active Bench Context</h3>
                      <div className="ab-kv-row">
                        <span className="muted">Adapter</span>
                        <span className="ab-kv-val">
                          {runtimeDisplayName}
                          {runtimeVersion ? ` ${runtimeVersion}` : ""}
                        </span>
                      </div>
                      <div className="ab-kv-row">
                        <span className="muted">Connection</span>
                        <span className="ab-kv-val">{viewportStateLabel}</span>
                      </div>
                      {activeContext?.conversationKey && (
                        <div className="ab-kv-row">
                          <span className="muted">Conversation</span>
                          <span className="ab-kv-val">
                            {activeContext.conversationKey}
                          </span>
                        </div>
                      )}
                      {bench && (
                        <div className="ab-kv-row">
                          <span className="muted">Storage</span>
                          <span className="ab-kv-val">
                            {formatBytesGiB(bench.storage.used_bytes)} /{" "}
                            {formatBytesGiB(bench.storage.limit_bytes)} GiB
                          </span>
                        </div>
                      )}
                    </section>

                    <section className="ab-drawer-section">
                      <h3>Quick Actions</h3>
                      {activeContext?.conversationKey &&
                        (effectiveCapabilities.deep_link_conversation ? (
                          <button
                            type="button"
                            className="btn"
                            onClick={() =>
                              sendOpenConversation(
                                activeContext.conversationKey
                              )
                            }
                          >
                            Focus active conversation
                          </button>
                        ) : (
                          <p
                            className="mono-muted"
                            data-testid="cap-notice-drawer-deep-link"
                          >
                            Conversation deep linking is disabled by this
                            runtime.
                          </p>
                        ))}
                      {effectiveCapabilities.native_swarm_board ? (
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => navigate("swarm")}
                        >
                          Open State &amp; Swarm Control Room
                        </button>
                      ) : (
                        <p
                          className="mono-muted"
                          data-testid="cap-notice-drawer-swarm"
                        >
                          Native Swarm Board integration is disabled by this
                          runtime.
                        </p>
                      )}
                      {effectiveCapabilities.guest_invites ? (
                        <button
                          type="button"
                          className="btn"
                          onClick={() => navigate("benches")}
                        >
                          Manage guest invites
                        </button>
                      ) : (
                        <p
                          className="mono-muted"
                          data-testid="cap-notice-guest-invites"
                        >
                          Guest invites are disabled for this runtime.
                        </p>
                      )}
                      <button
                        type="button"
                        className="btn"
                        onClick={() => navigate("benches")}
                      >
                        Back to Benches
                      </button>
                    </section>
                  </>
                )}
              </div>
            </aside>
          </>
        )}
      </div>
    </div>
  );
}

export default ActiveBench;
