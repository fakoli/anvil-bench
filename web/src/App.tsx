import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  AnvilApiClient,
  ApiError,
  api as defaultApi,
  type BenchResponse,
  type BenchesResponse,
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

export type { WorkspaceId, ThemeMode, ToastKind };

export interface WorkspaceSlotContext {
  api: AnvilApiClient;
  session: SessionResponse | null;
  bench: BenchResponse | null;
  benches: BenchesResponse | null;
  activeBenchId: string | null;
  theme: ThemeMode;
  navigate: (workspace: WorkspaceId) => void;
  selectBench: (sandboxId: string) => void;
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
  initialWorkspace?: WorkspaceId;
  initialTheme?: ThemeMode;
  initialSession?: SessionResponse | null;
  initialBench?: BenchResponse | null;
  initialBenches?: BenchesResponse | null;
  skipBootstrap?: boolean;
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

function formatStorageSummary(storage?: StorageMetrics): StorageSummary | undefined {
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

function renderSlot(
  slot: WorkspaceSlot | undefined,
  context: WorkspaceSlotContext,
  fallbackTitle: string,
  fallbackDescription: string
): ReactNode {
  if (typeof slot === "function") {
    return slot(context);
  }
  if (slot !== undefined) {
    return slot;
  }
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
            <h2>Workspace ready</h2>
            <span className="stamp">Connected</span>
          </div>
          <p className="muted">
            {context.bench
              ? `Active bench ${context.bench.sandbox_id} (${context.bench.status}).`
              : "Waiting for bench telemetry from the Control API."}
          </p>
        </section>
      </div>
    </>
  );
}

export function App({
  apiClient = defaultApi,
  slots = {},
  initialWorkspace,
  initialTheme = "light",
  initialSession = null,
  initialBench = null,
  initialBenches = null,
  skipBootstrap = false,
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
  const [signedOut, setSignedOut] = useState(false);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ShellToast[]>([]);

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
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          setSignedOut(true);
          return;
        }
        setBootstrapError(err.userMessage);
      }
    }
  }, [apiClient]);

  useEffect(() => {
    if (skipBootstrap) return;
    const controller = new AbortController();
    let cancelled = false;

    const load = async () => {
      try {
        const sess = await apiClient.bootstrapSession(controller.signal);
        if (cancelled) return;
        setSession(sess);
        setSignedOut(false);
        setBootstrapError(null);
        await refreshBench();
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError) {
          if (err.status === 401) {
            setSignedOut(true);
            return;
          }
          setBootstrapError(err.userMessage);
        }
      }
    };

    void load();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [apiClient, refreshBench, skipBootstrap]);

  const role: UserRole = session?.role ?? bench?.role ?? "member";
  const username = session?.username ?? bench?.username ?? "operator";

  // Ensure non-admins cannot remain on the admin workspace tab
  useEffect(() => {
    if (workspace === "admin" && role !== "admin") {
      setWorkspace("active");
    }
  }, [workspace, role]);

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
          isOwn: true,
        });
      }
      for (const invited of benches.invited) {
        items.push({
          sandboxId: invited.sandbox_id,
          ownerLabel: `@${invited.owner_username}`,
          label: `${invited.owner_username}'s Bench`,
          status: invited.status,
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
    return "Runtime";
  }, [bench]);

  const selectBench = useCallback(
    (sandboxId: string) => {
      setActiveBenchId(sandboxId);
      const chosen = switcherBenches.find((item) => item.sandboxId === sandboxId);
      if (chosen) {
        notify(`Switched active context to ${chosen.ownerLabel}'s bench.`);
      }
    },
    [switcherBenches, notify]
  );

  const handleReturnOwnBench = useCallback(() => {
    const own = switcherBenches.find((item) => item.isOwn);
    if (own) {
      selectBench(own.sandboxId);
    }
  }, [switcherBenches, selectBench]);

  const handleSignOut = useCallback(() => {
    apiClient.clearCsrfToken();
    setSignedOut(true);
  }, [apiClient]);

  const handleSignInAgain = useCallback(() => {
    setSignedOut(false);
    if (!skipBootstrap) {
      void apiClient
        .bootstrapSession()
        .then((sess) => {
          setSession(sess);
          return refreshBench();
        })
        .catch((err) => {
          if (err instanceof ApiError) {
            setBootstrapError(err.userMessage);
          }
        });
    }
  }, [apiClient, refreshBench, skipBootstrap]);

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
        slots.active,
        slotContext,
        "Active Bench",
        "Origin-isolated runtime viewport, Architectural Title-Block Strip, and live SSE provisioning."
      );
      break;
    case "benches":
      content = renderSlot(
        slots.benches,
        slotContext,
        "Benches & Invites",
        "Manage your persistent 16 GiB workspace volume, collaborator benches, and single-origin invite links."
      );
      break;
    case "capabilities":
      content = renderSlot(
        slots.capabilities,
        slotContext,
        "Capabilities",
        "Scoped Router API keys, personal memory review, CLI device login, and account security."
      );
      break;
    case "swarm":
      content = renderSlot(
        slots.swarm,
        slotContext,
        "State & Swarm Control Room",
        "Direct anvil-rs PRDs, task waves, persistent bots, and live Agent Message Board."
      );
      break;
    case "admin":
      content = renderSlot(
        slots.admin,
        slotContext,
        "Operator Console",
        "User creation, grants, router approvals, fleet storage, and edge certificate health."
      );
      break;
  }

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
      activeBenchLabel={selectedBenchItem?.ownerLabel ?? `@${username}`}
      activeBenchStatus={
        selectedBenchItem?.status ?? bench?.status ?? "Ready"
      }
      activeRuntimeName={activeRuntimeName}
      isGuestSession={isGuestSession}
      guestOwnerLabel={selectedBenchItem?.ownerLabel}
      onReturnOwnBench={isGuestSession ? handleReturnOwnBench : undefined}
      benches={switcherBenches}
      onSelectBench={selectBench}
      onShareBench={() => navigate("benches")}
      storageSummary={formatStorageSummary(bench?.storage)}
      signedOut={signedOut}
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
