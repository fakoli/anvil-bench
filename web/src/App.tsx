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
  createBenchScopedApi,
  type BenchResponse,
  type BenchesResponse,
  type RuntimeBridgeMessage,
  type SessionResponse,
  type StorageMetrics,
  type UserRole,
} from "./api";
import {
  Shell,
  type AdminPage,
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
  linkedPrd?: string;
  setLinkedPrd?: (prdId: string | undefined) => void;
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
  chatOnly?: boolean;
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
 * <meta name="anvil-runtime-origin"> -> current single-origin HTTPS window
 * location -> ActiveBench default.
 * Never derives the allowlist from API bench.runtime.ui.embed_url so
 * ActiveBench's validateEmbedUrl check cannot become self-referential.
 */
export function resolveAllowedRuntimeOrigins(
  explicitOrigins: string[] | undefined
): string[] | undefined {
  if (explicitOrigins !== undefined) {
    return explicitOrigins;
  }
  const metaOrigin = readConfiguredRuntimeOriginMeta();
  if (metaOrigin) {
    return [metaOrigin];
  }
  if (typeof window !== "undefined") {
    const windowOrigin = parseHttpsOrigin(window.location.origin);
    if (windowOrigin) {
      return [windowOrigin];
    }
  }
  return undefined;
}

export function isSafeSameOriginSwitchPath(path: string): boolean {
  return SAFE_SWITCH_PATH_RE.test(path);
}

export function isSafeSameOriginPath(path: string): boolean {
  return path.startsWith("/") && !path.startsWith("//") && !path.includes("\\");
}

/**
 * Validates a post-signout logout redirect URL: permits only safe same-origin
 * relative paths or HTTPS origins with no embedded credentials or wildcards.
 */
export function isSafeLogoutUrl(
  raw: string | null | undefined
): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || /[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  if (isSafeSameOriginPath(trimmed)) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (!parsed.hostname || parsed.hostname.includes("*")) return null;
    return parsed.href;
  } catch {
    return null;
  }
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
  if (hash.startsWith("#benches/_anvil/join/")) return "benches";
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

export function parseWorkspacePath(pathname: string): WorkspaceId | null {
  const cleaned = pathname.replace(/^\/+|\/+$/g, "").trim().toLowerCase();
  const firstSegment = cleaned.split("/")[0] ?? "";
  switch (firstSegment) {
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

export function resolveWorkspaceFromLocation(
  loc: Pick<Location, "hash" | "pathname">
): WorkspaceId {
  return (
    parseWorkspaceHash(loc.hash) ?? parseWorkspacePath(loc.pathname) ?? "active"
  );
}

function extractFirstPrdId(raw: unknown): string | undefined {
  let list: unknown[] = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (raw && typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    if (Array.isArray(rec.prds)) {
      list = rec.prds;
    } else if (Array.isArray(rec.items)) {
      list = rec.items;
    }
  }
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const refRec =
      rec.ref && typeof rec.ref === "object"
        ? (rec.ref as Record<string, unknown>)
        : null;
    const candidate =
      (typeof refRec?.prd_id === "string" && refRec.prd_id.trim()) ||
      (typeof rec.prd_id === "string" && rec.prd_id.trim()) ||
      (typeof rec.id === "string" && rec.id.trim()) ||
      (typeof rec.prdId === "string" && rec.prdId.trim()) ||
      "";
    if (candidate) {
      return candidate;
    }
  }
  return undefined;
}

function countActiveSwarms(raw: unknown): number {
  let list: unknown[] = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (raw && typeof raw === "object") {
    const rec = raw as Record<string, unknown>;
    if (Array.isArray(rec.swarms)) {
      list = rec.swarms;
    } else if (Array.isArray(rec.boards)) {
      list = rec.boards;
    } else if (Array.isArray(rec.items)) {
      list = rec.items;
    }
  }
  let active = 0;
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const status =
      typeof rec.status === "string" ? rec.status.trim().toLowerCase() : "";
    if (status !== "completed" && status !== "archived") {
      active += 1;
    }
  }
  return active;
}

function formatStorageSummary(
  storage?: StorageMetrics
): StorageSummary | undefined {
  if (!storage || storage.limit_bytes <= 0) {
    return undefined;
  }
  const gib = 1024 * 1024 * 1024;
  return {
    volumeFraction: storage.used_bytes / storage.limit_bytes,
    inodeFraction: storage.limit_inodes > 0 ? storage.used_inodes / storage.limit_inodes : 0,
    usedGiB: (storage.used_bytes / gib).toFixed(1),
    limitGiB: (storage.limit_bytes / gib).toFixed(1),
    usedInodes: `${(storage.used_inodes / 1000).toFixed(1)}k`,
    limitInodes: `${Math.round(storage.limit_inodes / 1000)}k`,
  };
}

export type OperatorConsoleTabId = AdminPage;

const OPERATOR_TABS: ReadonlyArray<{ id: OperatorConsoleTabId; label: string; compact: string }> = [
  { id: "users", label: "Users & Grants", compact: "Users" },
  { id: "approvals", label: "Router Approvals", compact: "Approvals" },
  { id: "fleet", label: "Fleet & Storage", compact: "Fleet" },
  { id: "health", label: "Edge & Health", compact: "Health" },
];

export interface OperatorConsoleProps {
  context: WorkspaceSlotContext;
  initialTab?: OperatorConsoleTabId;
  page?: AdminPage;
  initialPendingApprovals?: number | null;
  onPendingApprovalsChange?: (count: number) => void;
}

export function OperatorConsole({
  context,
  initialTab = "users",
  page,
  initialPendingApprovals = null,
  onPendingApprovalsChange,
}: OperatorConsoleProps) {
  const [tab, setActiveTab] = useState<OperatorConsoleTabId>(initialTab);
  const activeTab = page ?? tab;
  const [pendingApprovals, setPendingApprovals] = useState<number | null>(
    initialPendingApprovals
  );
  const tabRefs = useRef<Record<OperatorConsoleTabId, HTMLButtonElement | null>>({
    users: null,
    approvals: null,
    fleet: null,
    health: null,
  });
  const idPrefix = useId();
  const effectiveRole = context.session?.role ?? null;

  useEffect(() => {
    if (initialPendingApprovals !== null) {
      setPendingApprovals(initialPendingApprovals);
    }
  }, [initialPendingApprovals]);

  const handlePendingApprovalsChange = useCallback(
    (count: number) => {
      setPendingApprovals(count);
      onPendingApprovalsChange?.(count);
    },
    [onPendingApprovalsChange]
  );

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
      {!page && <div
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
              aria-label={tab.label}
              aria-controls={getPanelId(tab.id)}
              tabIndex={isSelected ? 0 : -1}
              className={`subtab${isSelected ? " active" : ""}`}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(event) => handleTabKeyDown(event, index)}
            >
              <span className="desktop-sm-hide">{tab.label}</span>
              <span className="mobile-only">{tab.compact}</span>
              {tab.id === "approvals" &&
                pendingApprovals !== null &&
                pendingApprovals > 0 && (
                  <span className="tab-count tabular">{pendingApprovals}</span>
                )}
            </button>
          );
        })}
      </div>}

      <div
        role={page ? undefined : "tabpanel"}
        id={getPanelId(activeTab)}
        aria-labelledby={page ? undefined : getTabId(activeTab)}
      >
        {activeTab === "users" && <AdminUsers context={context} />}
        {activeTab === "approvals" && (
          <AdminApprovals
            context={context}
            onPendingCountChange={handlePendingApprovalsChange}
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
  chatOnly = false,
  onSwitchBench,
  onSignOut,
  signOutUrl,
}: AppProps) {
  const [requestedWorkspace, setWorkspace] = useState<WorkspaceId | null>(() => {
    if (initialWorkspace) return initialWorkspace;
    if (typeof window !== "undefined") {
      if (window.location.pathname === "/" && !window.location.hash) return null;
      return resolveWorkspaceFromLocation(window.location);
    }
    return "active";
  });
  const [theme, setTheme] = useState<ThemeMode>(initialTheme);
  const [session, setSession] = useState<SessionResponse | null>(initialSession);
  const [bench, setBench] = useState<BenchResponse | null>(initialBench);
  const [adminPage, setAdminPage] = useState<AdminPage>("users");
  const workspace = chatOnly ? "swarm" : requestedWorkspace ?? (
    (bench?.status === "ready" || bench?.status === "running") && bench.runtime?.ui?.capabilities?.native_swarm_board ? "swarm" : "active"
  );
  const [benches, setBenches] = useState<BenchesResponse | null>(initialBenches);
  const [activeBenchId, setActiveBenchId] = useState<string | null>(
    initialBenches?.active_sandbox_id ?? initialBench?.sandbox_id ?? null
  );
  // Retain the live chat tree across workspace switches only in its original scope.
  const scope = JSON.stringify([session?.principal, session?.sid, session?.epoch,
    session?.role, activeBenchId]);
  const [chatScope, setChatScope] = useState<string>();
  useEffect(() => {
    if (workspace === "swarm" && session) setChatScope(scope);
  }, [workspace, scope, session]);
  const [linkedPrd, setLinkedPrd] = useState<string | undefined>(undefined);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState<number>(0);
  const [activeSwarmsCount, setActiveSwarmsCount] = useState<number>(0);
  const [stateConflictCount, setStateConflictCount] = useState<number>(0);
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
    setWorkspace(null);
    setChatScope(undefined);
    setAdminPage("users");
    setToasts([]);
    setBench(null);
    setBenches(null);
    setActiveBenchId(null);
    setLinkedPrd(undefined);
    setPendingApprovalsCount(0);
    setActiveSwarmsCount(0);
    setStateConflictCount(0);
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

  // Keep initialSession CSRF token synchronized with apiClient for skipBootstrap callers
  useEffect(() => {
    if (initialSession?.csrf_token && !apiClient.getCsrfToken()) {
      apiClient.setCsrfToken(initialSession.csrf_token);
    }
  }, [apiClient, initialSession?.csrf_token]);

  // Apply data-theme="light" | "dark" onto root element
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    if (chatOnly) {
      try { localStorage.setItem("theme", theme); } catch { /* Optional preference. */ }
    }
  }, [chatOnly, theme]);

  // Keep URL hash synchronized with workspace navigation (normalized onto root /#<workspace>)
  const navigate = useCallback((next: WorkspaceId) => {
    setWorkspace(next);
    if (typeof window !== "undefined") {
      const targetHash = `#${next}`;
      const normalizedPath = window.location.pathname !== "/" ? "/" : "";
      if (window.location.hash !== targetHash || normalizedPath) {
        window.history.replaceState(null, "", `/${targetHash}`);
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const syncFromLocation = () => {
      const parsed =
        parseWorkspaceHash(window.location.hash) ??
        parseWorkspacePath(window.location.pathname);
      if (parsed) {
        setWorkspace(parsed);
      }
    };
    window.addEventListener("hashchange", syncFromLocation);
    window.addEventListener("popstate", syncFromLocation);
    return () => {
      window.removeEventListener("hashchange", syncFromLocation);
      window.removeEventListener("popstate", syncFromLocation);
    };
  }, []);

  const refreshBench = useCallback(
    async (benchIdOverride?: string | null) => {
      const targetBenchId =
        benchIdOverride !== undefined ? benchIdOverride : activeBenchId;
      try {
        const [benchRes, benchesRes] = await Promise.all([
          apiClient.getMyBench(
            targetBenchId ? { benchId: targetBenchId } : undefined
          ),
          apiClient.listMyBenches(),
        ]);
        setBench(benchRes);
        setBenches(benchesRes);
        setActiveBenchId(
          targetBenchId ??
            benchesRes.active_sandbox_id ??
            benchRes.sandbox_id ??
            null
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
    },
    [activeBenchId, apiClient, clearSessionState]
  );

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
        if (chatOnly) setLoadState("ready");
        else await refreshBench(null);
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
  }, [apiClient, chatOnly, clearSessionState, skipBootstrap]);

  const role: UserRole | null = session?.role ?? null;
  const username: string | null = session?.username ?? bench?.username ?? null;

  // A first sign-in can race allocation. There is no sandbox event stream
  // until we get an ID, and the terminal event may already have passed.
  useEffect(() => {
    if (skipBootstrap || signedOut || bench?.status !== "provisioning") return;
    const timer = setTimeout(() => void refreshBench(bench.sandbox_id || null), 1500);
    return () => clearTimeout(timer);
  }, [bench, refreshBench, signedOut, skipBootstrap]);

  useEffect(() => {
    if (!session || signedOut) return;
    return apiClient.watchSession(session, () => {
      clearSessionState();
      setSignedOutMessage("Your access or account changed. Sign in to continue.");
      setSignedOut(true);
    });
  }, [apiClient, session, signedOut, clearSessionState]);

  // A guest can be invited while already signed in on their own bench.
  useEffect(() => {
    if (skipBootstrap || signedOut || !session) return;
    const controller = new AbortController();
    let pending = false;
    const update = async () => {
      if (document.hidden || pending) return;
      pending = true;
      try {
        await apiClient.getSession(controller.signal);
        if (chatOnly || controller.signal.aborted) return;
        const list = await apiClient.listMyBenches(controller.signal);
        if (controller.signal.aborted) return;
        setBenches(list);
        if (activeBenchId &&
            ![...list.owned, ...list.invited].some(item => item.sandbox_id === activeBenchId)) {
          setChatScope(undefined);
          setActiveBenchId(null);
          setBench(null);
          setWorkspace(null);
          await refreshBench(list.owned[0]?.sandbox_id ?? null);
          notify("Bench access ended. Returned to your bench.", "warn");
        }
      } catch { /* Keep the last known list. The server checks every grant. */ }
      finally { pending = false; }
    };
    window.addEventListener("focus", update);
    const timer = window.setInterval(update, 15000);
    return () => {
      controller.abort();
      window.removeEventListener("focus", update);
      window.clearInterval(timer);
    };
  }, [activeBenchId, apiClient, chatOnly, notify, refreshBench, session, signedOut, skipBootstrap]);

  // Background live nav badge polling: pending admin approvals (admin only)
  useEffect(() => {
    if (chatOnly || skipBootstrap || signedOut || role !== "admin") return;
    const controller = new AbortController();
    let cancelled = false;
    void apiClient
      .listAdminApprovals(controller.signal)
      .then((res) => {
        if (cancelled || !res || !Array.isArray(res.approvals)) return;
        const pending = res.approvals.filter(
          (item) =>
            typeof item?.status === "string" &&
            item.status.trim().toLowerCase() === "pending"
        ).length;
        setPendingApprovalsCount(pending);
      })
      .catch(() => {
        // Non-blocking badge hydration; Operator Console surfaces explicit errors.
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [apiClient, chatOnly, role, signedOut, skipBootstrap]);

  // Background live nav badges + linkedPrd hydration scoped to activeBenchId
  useEffect(() => {
    if (skipBootstrap || signedOut || !bench) return;
    const controller = new AbortController();
    let cancelled = false;
    const opts = { benchId: activeBenchId, signal: controller.signal };

    void apiClient
      .listSwarms<unknown>(opts)
      .then((raw) => {
        if (cancelled) return;
        setActiveSwarmsCount(countActiveSwarms(raw));
      })
      .catch(() => {
        // Non-blocking badge hydration.
      });

    void apiClient
      .listStatePrds<unknown>(opts)
      .then((raw) => {
        if (cancelled) return;
        const firstPrd = extractFirstPrdId(raw);
        if (firstPrd) {
          setLinkedPrd((prev) => prev ?? firstPrd);
        }
      })
      .catch(() => {
        // Non-blocking linked PRD hydration.
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [activeBenchId, apiClient, bench?.sandbox_id, signedOut, skipBootstrap]);

  // Enforce admin-only workspace only AFTER a confirmed non-admin role has resolved (R2-1)
  useEffect(() => {
    if (workspace === "admin" && role !== null && role !== "admin") {
      navigate(bench?.runtime?.ui?.capabilities?.native_swarm_board ? "swarm" : "active");
    }
  }, [workspace, role, navigate, bench]);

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
          setLinkedPrd(undefined);
          setActiveSwarmsCount(0);
          setStateConflictCount(0);
          setActiveBenchId(sandboxId);
          setBenches((prev) =>
            prev ? { ...prev, active_sandbox_id: sandboxId } : prev
          );
          navigate("active");
          notify(`Switched active context to ${chosen.ownerLabel}'s bench.`);
          return true;
        } catch (err) {
          notify(toUserErrorMessage(err), "error");
          return false;
        }
      }

      // Single-origin in-shell bench switching over /_runtime/ + ?bench_id=
      // Never navigates the top-level shell frame to a foreign origin.
      try {
        const nextBench = await apiClient.getMyBench({ benchId: sandboxId });
        await apiClient.primeSwitchTarget(targetPath);
        try {
          if (typeof window !== "undefined" && window.localStorage) {
            window.localStorage.removeItem("pi.sign-in");
          }
        } catch {
          // Ignore storage restrictions.
        }
        setPendingConversationKey(undefined);
        setPendingWorktree(undefined);
        setLinkedPrd(undefined);
        setActiveSwarmsCount(0);
        setStateConflictCount(0);
        setBench(nextBench);
        setActiveBenchId(sandboxId);
        setBenches((prev) =>
          prev ? { ...prev, active_sandbox_id: sandboxId } : prev
        );
        setBootstrapError(null);
        setLoadState("ready");
        navigate(workspace !== "active" && nextBench.runtime?.ui?.capabilities?.native_swarm_board ? "swarm" : "active");
        notify(`Switched active context to ${chosen.ownerLabel}'s bench.`);
        return true;
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearSessionState();
          setSignedOutError(err.userMessage);
          setSignedOut(true);
          return false;
        }
        notify(toUserErrorMessage(err), "error");
        return false;
      }
    },
    [
      apiClient,
      clearSessionState,
      navigate,
      notify,
      onSwitchBench,
      switcherBenches,
      workspace,
    ]
  );

  const handleReturnOwnBench = useCallback(() => {
    const own = switcherBenches.find((item) => item.isOwn);
    if (own) {
      void selectBench(own.sandboxId);
    }
  }, [switcherBenches, selectBench]);

  const handleSignOut = useCallback(() => {
    setBootstrapError(null);
    setSignedOutError(null);

    if (onSignOut) {
      clearSessionState();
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

    const finalizeSignOut = (
      logoutUrl?: string | null,
      errMessage?: string | null
    ) => {
      clearSessionState();
      if (errMessage) {
        setSignedOutError(errMessage);
      }
      const safeRedirect =
        isSafeLogoutUrl(logoutUrl) ?? isSafeLogoutUrl(signOutUrl);
      if (safeRedirect && typeof window !== "undefined") {
        window.location.assign(safeRedirect);
        return;
      }
      setSignedOutMessage(
        "Local bench view locked and session cache cleared. Your upstream identity provider session remains active until you sign out there."
      );
      setSignedOut(true);
    };

    void apiClient
      .signOut()
      .then((resp) => {
        finalizeSignOut(resp.logout_url ?? null);
      })
      .catch((err) => {
        // Fail-closed: always clear local session state even if server sign-out errors.
        const errMsg =
          err instanceof ApiError && err.status >= 400
            ? err.userMessage
            : null;
        finalizeSignOut(null, errMsg);
      });
  }, [apiClient, clearSessionState, onSignOut, signOutUrl]);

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
        if (!chatOnly) await refreshBench();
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
  }, [apiClient, chatOnly, clearSessionState, refreshBench, skipBootstrap]);

  const effectiveAllowedRuntimeOrigins = useMemo(
    () => resolveAllowedRuntimeOrigins(allowedRuntimeOrigins),
    [allowedRuntimeOrigins]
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
          branch: message.payload.branch ?? "",
        });
        navigate("active");
      }
    },
    [navigate]
  );

  const handleSelectPrd = useCallback((prdId: string) => {
    setLinkedPrd(prdId || undefined);
  }, []);

  const handleStateSummaryChange = useCallback(
    ({ conflictCount }: { prdCount: number; conflictCount: number }) => {
      setStateConflictCount(conflictCount);
    },
    []
  );

  const handleDrawerFocusWorktree = useCallback(
    (path: string, branch: string) => {
      setPendingWorktree({ path, branch });
    },
    []
  );

  const scopedApi = useMemo(
    () =>
      activeBenchId ? createBenchScopedApi(apiClient, activeBenchId) : apiClient,
    [activeBenchId, apiClient]
  );

  const slotContext: WorkspaceSlotContext = {
    api: scopedApi,
    session,
    bench,
    benches,
    activeBenchId,
    linkedPrd,
    setLinkedPrd,
    theme,
    navigate,
    selectBench,
    refreshBench,
    notify,
  };

  const chat = !signedOut && (workspace === "swarm" || (session && chatScope === scope)) &&
    (session || skipBootstrap) && renderSlot(
      slots.swarm ?? ((ctx) => (
        <SwarmBoard context={ctx} visible={workspace === "swarm"} onBridgeMessage={handleSwarmBridgeMessage} />
      )),
      slotContext, "Project chat", "Channels, agents and projects.", loadState, bootstrapError
    );
  let content: ReactNode;
  switch (workspace) {
    case "active":
      content = renderSlot(
        slots.active ??
          ((ctx) => (
            <ActiveBench
              context={ctx}
              linkedPrd={linkedPrd}
              allowedRuntimeOrigins={effectiveAllowedRuntimeOrigins}
              drawerContent={
                <StatePanel
                  key={ctx.activeBenchId ?? "default"}
                  api={ctx.api}
                  selectedPrdId={linkedPrd ?? null}
                  onSelectPrd={handleSelectPrd}
                  onSummaryChange={handleStateSummaryChange}
                  onFocusWorktree={handleDrawerFocusWorktree}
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
      content = !chat && loadState === "loading" ? <p role="status">Opening chat…</p> : null;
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
          slots.admin ??
            ((ctx) => (
              <OperatorConsole
                context={ctx}
                page={adminPage}
                initialPendingApprovals={pendingApprovalsCount}
                onPendingApprovalsChange={setPendingApprovalsCount}
              />
            )),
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
      key={scope}
      chatOnly={chatOnly}
      chat={chat}
      adminPage={adminPage}
      onAdminPageChange={setAdminPage}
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
      onShareBench={chatOnly ? undefined : () => navigate("benches")}
      storageSummary={formatStorageSummary(bench?.storage)}
      swarmBadgeCount={
        activeSwarmsCount > 0 ? activeSwarmsCount : stateConflictCount
      }
      benchesBadgeCount={benches?.invited?.length ?? 0}
      adminBadgeCount={pendingApprovalsCount}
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
      {bootstrapError ? <>
        <div className="ws-body">
          <div className="inline-alert error" role="alert">
            {bootstrapError}
          </div>
        </div>
        {content}
      </> : content}
    </Shell>
  );
}

export default App;
