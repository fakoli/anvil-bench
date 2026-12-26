import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import {
  AnvilApiClient,
  ApiError,
  api as defaultApi,
  type BenchResponse,
  type BenchesResponse,
  type RuntimeBridgeMessage,
  type SessionResponse,
  type StorageMetrics,
  type UserRole,
} from "./api";
import {
  Shell,
  type ShellToast,
  type StorageSummary,
  type SwitcherBenchItem,
  type ThemeMode,
  type ToastKind,
  type WorkspaceId,
} from "./components/Shell";
import { ActiveBench } from "./views/ActiveBench";
import { AdminApprovals } from "./views/AdminApprovals";
import { AdminFleet } from "./views/AdminFleet";
import { AdminHealth } from "./views/AdminHealth";
import { AdminUsers } from "./views/AdminUsers";
import { Benches } from "./views/Benches";
import { Capabilities } from "./views/Capabilities";
import { StatePanel } from "./views/StatePanel";
import { SwarmBoard } from "./views/SwarmBoard";

export type { WorkspaceId, ThemeMode, ToastKind };

export interface WorkspaceSlotContext {
  api: AnvilApiClient;
  session: SessionResponse | null;
  bench: BenchResponse | null;
  benches: BenchesResponse | null;
  activeBenchId: string | null;
  theme: ThemeMode;
  navigate: (workspace: WorkspaceId) => void;
  selectBench: (sandboxId: string) => Promise<boolean>;
  refreshBench: () => Promise<void>;
  notify: (message: string, kind?: ToastKind) => void;
}

export type WorkspaceSlot =
  | ReactNode
  | ((context: WorkspaceSlotContext) => ReactNode);

export interface WorkspaceSlots {
  active?: WorkspaceSlot;
  benches?: WorkspaceSlot;
  capabilities?: WorkspaceSlot;
  swarm?: WorkspaceSlot;
  admin?: WorkspaceSlot;
}

export interface AppProps {
  apiClient?: AnvilApiClient;
  slots?: WorkspaceSlots;
  allowedRuntimeOrigins?: string[];
  initialWorkspace?: WorkspaceId;
  initialTheme?: ThemeMode;
  initialSession?: SessionResponse | null;
  initialBench?: BenchResponse | null;
  initialBenches?: BenchesResponse | null;
  skipBootstrap?: boolean;
  onSwitchBench?: (targetPath: string, sandboxId: string) => void | Promise<void>;
  onSignOut?: () => void | Promise<void>;
  signOutUrl?: string;
}

const SAFE_SWITCH_PATH_RE = /^\/_anvil\/(?:mine|switch\/[a-zA-Z0-9._-]+)$/;

function parseHttpsOrigin(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("*") || /^__[A-Z0-9_]+__$/.test(trimmed)) {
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

function readConfiguredRuntimeOriginMeta(): string | null {
  if (typeof document === "undefined") return null;
  const meta = document.querySelector<HTMLMetaElement>(
    'meta[name="anvil-runtime-origin"]'
  );
  return parseHttpsOrigin(meta?.content);
}

/**
 * Resolves the trusted HTTPS runtime origin allowlist for ActiveBench.
 * Priority: explicit AppProps.allowedRuntimeOrigins -> server-injected
 * <meta name="anvil-runtime-origin"> -> authenticated GET /api/v1/me/bench
 * runtime.ui.embed_url HTTPS origin -> ActiveBench default.
 */
export function resolveAllowedRuntimeOrigins(
  explicitOrigins: string[] | undefined,
  benchEmbedUrl: string | undefined
): string[] | undefined {
  if (explicitOrigins !== undefined) {
    return explicitOrigins;
  }
  const metaOrigin = readConfiguredRuntimeOriginMeta();
  if (metaOrigin) {
    return [metaOrigin];
  }
  const embedOrigin = parseHttpsOrigin(benchEmbedUrl);
  if (embedOrigin) {
    return [embedOrigin];
  }
  return undefined;
}

export function isSafeSameOriginSwitchPath(path: string): boolean {
  return SAFE_SWITCH_PATH_RE.test(path);
}

export function isSafeSameOriginPath(path: string): boolean {
  return path.startsWith("/") && !path.startsWith("//") && !path.includes("\\");
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function toUserErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    return err.userMessage;
  }
  return "Unable to load Anvil Bench session data. Refresh the page and try again.";
}

function parseWorkspaceHash(hash: string): WorkspaceId | null {
  const cleaned = hash.replace(/^#/, "").trim().toLowerCase();
  switch (cleaned) {
    case "active":
    case "bench":
      return "active";
    case "swarm":
      return "swarm";
    case "benches":
      return "benches";
    case "capabilities":
      return "capabilities";
    case "admin":
    case "operator":
      return "admin";
    default:
      return null;
  }
}

function formatStorageSummary(
  storage?: StorageMetrics
): StorageSummary | undefined {
  if (!storage || storage.limit_bytes <= 0) {
    return undefined;
  }
  const gib = 1024 * 1024 * 1024;
  return {
    usedGiB: (storage.used_bytes / gib).toFixed(1),
    limitGiB: (storage.limit_bytes / gib).toFixed(1),
    usedInodes: `${(storage.used_inodes / 1000).toFixed(1)}k`,
    limitInodes: `${Math.round(storage.limit_inodes / 1000)}k`,
  };
}

export type OperatorConsoleTabId = "users" | "approvals" | "fleet" | "health";

const OPERATOR_TABS: ReadonlyArray<{ id: OperatorConsoleTabId; label: string }> = [
  { id: "users", label: "Users & Grants" },
  { id: "approvals", label: "Router Approvals" },
  { id: "fleet", label: "Fleet & Storage" },
  { id: "health", label: "Edge & Health" },
];

export interface OperatorConsoleProps {
  context: WorkspaceSlotContext;
  initialTab?: OperatorConsoleTabId;
}

export function OperatorConsole({
  context,
  initialTab = "users",
}: OperatorConsoleProps) {
  const [activeTab, setActiveTab] = useState<OperatorConsoleTabId>(initialTab);
  const [pendingApprovals, setPendingApprovals] = useState<number | null>(null);
  const tabRefs = useRef<Record<OperatorConsoleTabId, HTMLButtonElement | null>>({
    users: null,
    approvals: null,
    fleet: null,
    health: null,
  });
  const idPrefix = useId();
  const effectiveRole = context.session?.role ?? context.bench?.role ?? null;

  const getTabId = (tabId: OperatorConsoleTabId) => `${idPrefix}-admin-tab-${tabId}`;
  const getPanelId = (tabId: OperatorConsoleTabId) =>
    `${idPrefix}-admin-panel-${tabId}`;

  const handleTabKeyDown = (
    event: ReactKeyboardEvent<HTMLButtonElement>,
    index: number
  ) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % OPERATOR_TABS.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + OPERATOR_TABS.length) % OPERATOR_TABS.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = OPERATOR_TABS.length - 1;
    }
    if (nextIndex === null) return;
    event.preventDefault();
    const nextTab = OPERATOR_TABS[nextIndex].id;
    setActiveTab(nextTab);
    tabRefs.current[nextTab]?.focus();
  };

  if (effectiveRole !== "admin") {
    return (
      <div className="operator-console" data-testid="operator-console-denied">
        <div className="ws-head">
          <div>
            <h1>Operator Console</h1>
            <p>
              User administration, router approvals, fleet storage, and edge
              certificate health.
            </p>
          </div>
        </div>
        <div className="ws-body">
          <section className="card" role="alert">
            <div className="card-head">
              <h2>Access Denied</h2>
              <span className="stamp stamp-red">403 Forbidden</span>
            </div>
            <p className="muted">
              Administrator privileges are required to view or modify the
              Operator Console.
            </p>
            <div>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => context.navigate("active")}
              >
                Return to Active Bench
              </button>
            </div>
          </section>
        </div>
      </div>
    );
  }

  return (
    <div className="operator-console" data-testid="operator-console">
      <div
        className="subtabs"
        role="tablist"
        aria-label="Operator Console sections"
      >
        {OPERATOR_TABS.map((tab, index) => {
          const isSelected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[tab.id] = el;
              }}
              type="button"
              role="tab"
              id={getTabId(tab.id)}
              aria-selected={isSelected}
              aria-controls={getPanelId(tab.id)}
              tabIndex={isSelected ? 0 : -1}
              className={`subtab${isSelected ? " active" : ""}`}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(event) => handleTabKeyDown(event, index)}
            >
              <span>{tab.label}</span>
              {tab.id === "approvals" &&
                pendingApprovals !== null &&
                pendingApprovals > 0 && (
                  <span className="tab-count tabular">{pendingApprovals}</span>
                )}
            </button>
          );
        })}
      </div>

      <div
        role="tabpanel"
        id={getPanelId(activeTab)}
        aria-labelledby={getTabId(activeTab)}
      >
        {activeTab === "users" && <AdminUsers context={context} />}
        {activeTab === "approvals" && (
          <AdminApprovals
            context={context}
            onPendingCountChange={setPendingApprovals}
          />
        )}
        {activeTab === "fleet" && <AdminFleet context={context} />}
        {activeTab === "health" && <AdminHealth context={context} />}
      </div>
    </div>
  );
}

function renderSlot(
  slot: WorkspaceSlot | undefined,
  context: WorkspaceSlotContext,
  fallbackTitle: string,
  fallbackDescription: string,
  loadState: "loading" | "ready" | "error",
  bootstrapError: string | null
): ReactNode {
  if (typeof slot === "function") {
    return slot(context);
  }
  if (slot !== undefined) {
    return slot;
  }

  const stampClass =
    loadState === "error"
      ? "stamp stamp-red"
      : loadState === "ready" && context.bench
        ? "stamp"
        : "stamp stamp-amber";
  const stampLabel =
    loadState === "error"
      ? "Unavailable"
      : loadState === "ready" && context.bench
        ? "Connected"
        : "Loading";
  const cardHeading =
    loadState === "error"
      ? "Control API unavailable"
      : loadState === "ready" && context.bench
        ? "Workspace ready"
        : "Connecting to bench…";
  const cardCopy =
    loadState === "error"
      ? (bootstrapError ?? "Bench telemetry could not be loaded.")
      : context.bench
        ? `Active bench ${context.bench.sandbox_id} (${context.bench.status}).`
        : "Loading session and bench telemetry from the Control API.";

  return (
    <>
      <div className="ws-head">
        <div>
          <h1>{fallbackTitle}</h1>
          <p>{fallbackDescription}</p>
        </div>
      </div>
      <div className="ws-body">
        <section className="card">
          <div className="card-head">
            <h2>{cardHeading}</h2>
            <span className={stampClass}>{stampLabel}</span>
          </div>
          <p className="muted">{cardCopy}</p>
        </section>
      </div>
    </>
  );
}

export function App({
  apiClient = defaultApi,
  slots = {},
  allowedRuntimeOrigins,
  initialWorkspace,
  initialTheme = "light",
  initialSession = null,
  initialBench = null,
  initialBenches = null,
  skipBootstrap = false,
  onSwitchBench,
  onSignOut,
  signOutUrl,
}: AppProps) {
  const [workspace, setWorkspace] = useState<WorkspaceId>(() => {
    if (initialWorkspace) return initialWorkspace;
    if (typeof window !== "undefined") {
      return parseWorkspaceHash(window.location.hash) ?? "active";
    }
    return "active";
  });
  const [theme, setTheme] = useState<ThemeMode>(initialTheme);
  const [session, setSession] = useState<SessionResponse | null>(initialSession);
  const [bench, setBench] = useState<BenchResponse | null>(initialBench);
  const [benches, setBenches] = useState<BenchesResponse | null>(initialBenches);
  const [activeBenchId, setActiveBenchId] = useState<string | null>(
    initialBenches?.active_sandbox_id ?? initialBench?.sandbox_id ?? null
  );
  const [authResolved, setAuthResolved] = useState<boolean>(
    Boolean(initialSession || initialBench || skipBootstrap)
  );
  const [loadState, setLoadState] = useState<"loading" | "ready" | "error">(
    initialBench || initialSession ? "ready" : skipBootstrap ? "ready" : "loading"
  );
  const [signedOut, setSignedOut] = useState(false);
  const [signedOutError, setSignedOutError] = useState<string | null>(null);
  const [signedOutMessage, setSignedOutMessage] = useState<string>(
    "Your Anvil Bench session has ended. Your identity provider session may still be active on this browser."
  );
  const [signingIn, setSigningIn] = useState(false);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ShellToast[]>([]);
  const [pendingConversationKey, setPendingConversationKey] = useState<
    string | undefined
  >(undefined);
  const [pendingWorktree, setPendingWorktree] = useState<
    { path: string; branch: string } | undefined
  >(undefined);

  const clearSessionState = useCallback(() => {
    apiClient.clearCsrfToken();
    setSession(null);
    setBench(null);
    setBenches(null);
    setActiveBenchId(null);
    setPendingConversationKey(undefined);
    setPendingWorktree(undefined);
    setAuthResolved(true);
  }, [apiClient]);

  const notify = useCallback((message: string, kind: ToastKind = "ok") => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    setToasts((prev) => [...prev, { id, message, kind }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3600);
  }, []);

  // Apply data-theme="light" | "dark" onto root element
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  // Keep URL hash synchronized with workspace navigation
  const navigate = useCallback((next: WorkspaceId) => {
    setWorkspace(next);
    if (typeof window !== "undefined") {
      const targetHash = `#${next}`;
      if (window.location.hash !== targetHash) {
        window.history.replaceState(null, "", targetHash);
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onHashChange = () => {
      const parsed = parseWorkspaceHash(window.location.hash);
      if (parsed) {
        setWorkspace(parsed);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const refreshBench = useCallback(async () => {
    try {
      const [benchRes, benchesRes] = await Promise.all([
        apiClient.getMyBench(),
        apiClient.listMyBenches(),
      ]);
      setBench(benchRes);
      setBenches(benchesRes);
      setActiveBenchId(
        benchesRes.active_sandbox_id ?? benchRes.sandbox_id ?? null
      );
      setBootstrapError(null);
      setLoadState("ready");
    } catch (err) {
      if (isAbortError(err)) return;
      if (err instanceof ApiError && err.status === 401) {
        clearSessionState();
        setSignedOutError(err.userMessage);
        setSignedOut(true);
        return;
      }
      setBootstrapError(toUserErrorMessage(err));
      setLoadState("error");
    }
  }, [apiClient, clearSessionState]);

  useEffect(() => {
    if (skipBootstrap) return;
    const controller = new AbortController();
    let cancelled = false;

    const load = async () => {
      setLoadState("loading");
      try {
        const sess = await apiClient.bootstrapSession(controller.signal);
        if (cancelled) return;
        setSession(sess);
        setAuthResolved(true);
        setSignedOut(false);
        setSignedOutError(null);
        setBootstrapError(null);
        await refreshBench();
      } catch (err) {
        if (cancelled || isAbortError(err)) return;
        if (err instanceof ApiError && err.status === 401) {
          clearSessionState();
          setSignedOutError(err.userMessage);
          setSignedOut(true);
          return;
        }
        setAuthResolved(true);
        setBootstrapError(toUserErrorMessage(err));
        setLoadState("error");
      }
    };

    void load();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [apiClient, clearSessionState, refreshBench, skipBootstrap]);

  const role: UserRole | null = session?.role ?? bench?.role ?? null;
  const username: string | null = session?.username ?? bench?.username ?? null;

  // Enforce admin-only workspace only AFTER a confirmed non-admin role has resolved (R2-1)
  useEffect(() => {
    if (workspace === "admin" && role !== null && role !== "admin") {
      navigate("active");
    }
  }, [workspace, role, navigate]);

  const switcherBenches = useMemo<SwitcherBenchItem[]>(() => {
    const items: SwitcherBenchItem[] = [];
    if (benches) {
      for (const owned of benches.owned) {
        items.push({
          sandboxId: owned.sandbox_id,
          ownerLabel: `@${owned.owner_username}`,
          label: "My Bench",
          status: owned.status,
          runtimeName: bench?.runtime.ui.display_name,
          switchPath: "/_anvil/mine",
          isOwn: true,
        });
      }
      for (const invited of benches.invited) {
        items.push({
          sandboxId: invited.sandbox_id,
          ownerLabel: `@${invited.owner_username}`,
          label: `${invited.owner_username}'s Bench`,
          status: invited.status,
          switchPath: invited.switch_path,
          isOwn: false,
        });
      }
    } else if (bench) {
      items.push({
        sandboxId: bench.sandbox_id,
        ownerLabel: `@${bench.username}`,
        label: "My Bench",
        status: bench.status,
        runtimeName: `${bench.runtime.ui.display_name} ${bench.runtime.ui.version}`.trim(),
        switchPath: "/_anvil/mine",
        isOwn: true,
      });
    }
    return items;
  }, [benches, bench]);

  const selectedBenchItem = useMemo(() => {
    if (!activeBenchId) return switcherBenches[0];
    return (
      switcherBenches.find((item) => item.sandboxId === activeBenchId) ??
      switcherBenches[0]
    );
  }, [switcherBenches, activeBenchId]);

  const isGuestSession = Boolean(selectedBenchItem && !selectedBenchItem.isOwn);

  const activeRuntimeName = useMemo(() => {
    const ui = bench?.runtime?.ui;
    if (ui?.display_name) {
      return ui.version ? `${ui.display_name} ${ui.version}` : ui.display_name;
    }
    if (bench?.runtime?.adapter) {
      return bench.runtime.version
        ? `${bench.runtime.adapter} ${bench.runtime.version}`
        : bench.runtime.adapter;
    }
    return loadState === "error" ? "Unavailable" : "Connecting";
  }, [bench, loadState]);

  const selectBench = useCallback(
    async (sandboxId: string): Promise<boolean> => {
      const chosen = switcherBenches.find(
        (item) => item.sandboxId === sandboxId
      );
      if (!chosen) {
        notify("Unable to switch bench: target bench was not found.", "error");
        return false;
      }

      const targetPath = chosen.isOwn ? "/_anvil/mine" : (chosen.switchPath ?? "");
      if (!isSafeSameOriginSwitchPath(targetPath)) {
        notify(
          "Unable to switch bench: invalid same-origin switch path.",
          "error"
        );
        return false;
      }

      if (onSwitchBench) {
        try {
          await Promise.resolve(onSwitchBench(targetPath, sandboxId));
          setPendingConversationKey(undefined);
          setPendingWorktree(undefined);
          setActiveBenchId(sandboxId);
          notify(`Switched active context to ${chosen.ownerLabel}'s bench.`);
          return true;
        } catch (err) {
          notify(toUserErrorMessage(err), "error");
          return false;
        }
      }

      if (typeof window !== "undefined") {
        setPendingConversationKey(undefined);
        setPendingWorktree(undefined);
        window.location.assign(targetPath);
        return true;
      }
      return false;
    },
    [switcherBenches, onSwitchBench, notify]
  );

  const handleReturnOwnBench = useCallback(() => {
    const own = switcherBenches.find((item) => item.isOwn);
    if (own) {
      void selectBench(own.sandboxId);
    }
  }, [switcherBenches, selectBench]);

  const handleSignOut = useCallback(() => {
    clearSessionState();
    setBootstrapError(null);
    setSignedOutError(null);

    if (onSignOut) {
      void Promise.resolve(onSignOut())
        .then(() => {
          setSignedOutMessage(
            "Your Anvil Bench session has ended. Your identity provider session may still be active on this browser."
          );
          setSignedOut(true);
        })
        .catch((err) => {
          setSignedOutError(toUserErrorMessage(err));
          setSignedOut(true);
        });
      return;
    }

    if (
      signOutUrl &&
      typeof window !== "undefined" &&
      isSafeSameOriginPath(signOutUrl)
    ) {
      window.location.assign(signOutUrl);
      return;
    }

    setSignedOutMessage(
      "Local bench view locked and session cache cleared. Your upstream identity provider session remains active until you sign out there."
    );
    setSignedOut(true);
  }, [clearSessionState, onSignOut, signOutUrl]);

  const handleSignInAgain = useCallback(() => {
    if (skipBootstrap) {
      setSignedOutError(null);
      setSignedOut(false);
      return;
    }

    setSigningIn(true);
    setSignedOutError(null);

    void apiClient
      .bootstrapSession()
      .then(async (sess) => {
        setSession(sess);
        setAuthResolved(true);
        setSignedOut(false);
        setSignedOutError(null);
        await refreshBench();
      })
      .catch((err) => {
        if (isAbortError(err)) return;
        clearSessionState();
        setSignedOutError(toUserErrorMessage(err));
        setSignedOut(true);
      })
      .finally(() => {
        setSigningIn(false);
      });
  }, [apiClient, clearSessionState, refreshBench, skipBootstrap]);

  const effectiveAllowedRuntimeOrigins = useMemo(
    () =>
      resolveAllowedRuntimeOrigins(
        allowedRuntimeOrigins,
        bench?.runtime?.ui?.embed_url
      ),
    [allowedRuntimeOrigins, bench?.runtime?.ui?.embed_url]
  );

  const handlePendingConversationConsumed = useCallback(
    (conversationKey: string) => {
      setPendingConversationKey((prev) =>
        prev === conversationKey ? undefined : prev
      );
    },
    []
  );

  const handlePendingWorktreeConsumed = useCallback(
    (worktree: { path: string; branch: string }) => {
      setPendingWorktree((prev) =>
        prev && prev.path === worktree.path && prev.branch === worktree.branch
          ? undefined
          : prev
      );
    },
    []
  );

  const handleSwarmBridgeMessage = useCallback(
    (message: RuntimeBridgeMessage) => {
      if (message.type === "anvil:open-conversation") {
        setPendingConversationKey(message.payload.conversationKey);
        navigate("active");
      } else if (message.type === "anvil:focus-worktree") {
        setPendingWorktree({
          path: message.payload.path,
          branch: message.payload.branch,
        });
        navigate("active");
      }
    },
    [navigate]
  );

  const slotContext: WorkspaceSlotContext = {
    api: apiClient,
    session,
    bench,
    benches,
    activeBenchId,
    theme,
    navigate,
    selectBench,
    refreshBench,
    notify,
  };

  let content: ReactNode;
  switch (workspace) {
    case "active":
      content = renderSlot(
        slots.active ??
          ((ctx) => (
            <ActiveBench
              context={ctx}
              allowedRuntimeOrigins={effectiveAllowedRuntimeOrigins}
              drawerContent={
                <StatePanel
                  api={ctx.api}
                  onFocusWorktree={(path, branch) =>
                    setPendingWorktree({ path, branch })
                  }
                />
              }
              pendingConversationKey={pendingConversationKey}
              pendingWorktree={pendingWorktree}
              onPendingConversationConsumed={handlePendingConversationConsumed}
              onPendingWorktreeConsumed={handlePendingWorktreeConsumed}
            />
          )),
        slotContext,
        "Active Bench",
        "Origin-isolated runtime viewport, Architectural Title-Block Strip, and live SSE provisioning.",
        loadState,
        bootstrapError
      );
      break;
    case "benches":
      content = renderSlot(
        slots.benches ?? ((ctx) => <Benches context={ctx} />),
        slotContext,
        "Benches & Invites",
        "Manage your persistent 16 GiB workspace volume, collaborator benches, and single-origin invite links.",
        loadState,
        bootstrapError
      );
      break;
    case "capabilities":
      content = renderSlot(
        slots.capabilities ?? ((ctx) => <Capabilities context={ctx} />),
        slotContext,
        "Capabilities",
        "Scoped Router API keys, personal memory review, CLI device login, and account security.",
        loadState,
        bootstrapError
      );
      break;
    case "swarm":
      content = renderSlot(
        slots.swarm ??
          ((ctx) => (
            <SwarmBoard
              context={ctx}
              onBridgeMessage={handleSwarmBridgeMessage}
            />
          )),
        slotContext,
        "State & Swarm Control Room",
        "Direct anvil-rs PRDs, task waves, persistent bots, and live Agent Message Board.",
        loadState,
        bootstrapError
      );
      break;
    case "admin":
      if (!authResolved || role !== "admin") {
        content = renderSlot(
          undefined,
          slotContext,
          "Operator Console",
          role !== null
            ? "Administrator privileges are required to access the Operator Console."
            : "Verifying administrator session before opening Operator Console.",
          loadState,
          bootstrapError
        );
      } else {
        content = renderSlot(
          slots.admin ?? ((ctx) => <OperatorConsole context={ctx} />),
          slotContext,
          "Operator Console",
          "User creation, grants, router approvals, fleet storage, and edge certificate health.",
          loadState,
          bootstrapError
        );
      }
      break;
  }

  const activeBenchLabel =
    selectedBenchItem?.ownerLabel ??
    (username
      ? `@${username}`
      : loadState === "error"
        ? "Bench unavailable"
        : "Loading bench…");
  const activeBenchStatus =
    selectedBenchItem?.status ??
    bench?.status ??
    (loadState === "error" ? "Unavailable" : "Connecting");

  return (
    <Shell
      workspace={workspace}
      onWorkspaceChange={navigate}
      theme={theme}
      onToggleTheme={() =>
        setTheme((prev) => (prev === "light" ? "dark" : "light"))
      }
      username={username}
      role={role}
      activeBenchLabel={activeBenchLabel}
      activeBenchStatus={activeBenchStatus}
      activeRuntimeName={activeRuntimeName}
      isGuestSession={isGuestSession}
      guestOwnerLabel={selectedBenchItem?.ownerLabel}
      onReturnOwnBench={isGuestSession ? handleReturnOwnBench : undefined}
      benches={switcherBenches}
      onSelectBench={selectBench}
      onShareBench={() => navigate("benches")}
      storageSummary={formatStorageSummary(bench?.storage)}
      signedOut={signedOut}
      signedOutError={signedOutError}
      signedOutMessage={signedOutMessage}
      signingIn={signingIn}
      onSignOut={handleSignOut}
      onSignInAgain={handleSignInAgain}
      originHost={
        typeof window !== "undefined" && window.location.host
          ? window.location.host
          : "bench.example.test"
      }
      toasts={toasts}
    >
      {bootstrapError && (
        <div className="ws-body">
          <div className="inline-alert error" role="alert">
            {bootstrapError}
          </div>
        </div>
      )}
      {content}
    </Shell>
  );
}

export default App;
