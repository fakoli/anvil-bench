import { RefreshButton } from "../components/Icon";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import {
  ApiError,
  type FleetResponse,
  type FleetSandbox,
  type SandboxAction,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./AdminFleet.css";

export interface AdminFleetProps {
  context: WorkspaceSlotContext;
}

interface PendingDialogState {
  sandbox: FleetSandbox;
  action: SandboxAction;
}

interface ActionOutcome {
  kind: "ok" | "error";
  sandboxId: string;
  action: SandboxAction;
  message: string;
}

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

export function isAccessDeniedError(err: unknown): err is ApiError {
  if (!(err instanceof ApiError) || err.status !== 403) {
    return false;
  }
  const code = (err.code ?? "").trim().toLowerCase();
  return code === "admin_required" || code === "revoked";
}

function formatDurationSeconds(seconds: number): string {
  if (!Number.isFinite(seconds)) return "Unknown";
  if (seconds <= 0) return "Expired";
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${Math.max(1, minutes)}m`;
}

function syncDialogOpen(dialog: HTMLDialogElement | null, open: boolean): void {
  if (!dialog) return;
  if (open) {
    if (!dialog.open) {
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }
  } else if (dialog.open) {
    if (typeof dialog.close === "function") {
      dialog.close();
    } else {
      dialog.removeAttribute("open");
    }
  }
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0.0 GiB";
  if (bytes >= GIB) {
    return `${(bytes / GIB).toFixed(1)} GiB`;
  }
  return `${Math.round(bytes / MIB)} MiB`;
}

function formatInodes(count: number): string {
  if (!Number.isFinite(count) || count < 0) return "0";
  if (count >= 1000) {
    return `${(count / 1000).toFixed(1)}k`;
  }
  return String(Math.round(count));
}

function formatUtcStamp(date: Date): string {
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss} UTC`;
}

function formatRelativeAge(fetchedAt: Date, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((nowMs - fetchedAt.getTime()) / 1000));
  if (diffSec < 5) return "Just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  return `${diffHr}h ago`;
}

function getCapacityTone(used: number, max: number): "ok" | "warn" | "danger" {
  if (max <= 0) return "danger";
  const ratio = used / max;
  if (ratio >= 0.9) return "danger";
  if (ratio >= 0.75) return "warn";
  return "ok";
}

function getDataHeadroomTone(
  freeBytes: number,
  minFreeBytes: number
): "ok" | "warn" | "danger" {
  if (minFreeBytes <= 0) {
    return freeBytes > 0 ? "ok" : "danger";
  }
  if (freeBytes <= minFreeBytes) return "danger";
  if (freeBytes <= minFreeBytes * 1.5) return "warn";
  return "ok";
}

function getDataHeadroomPercent(
  freeBytes: number,
  minFreeBytes: number
): number {
  if (freeBytes <= 0) return 0;
  if (minFreeBytes <= 0) return 100;
  // 2x the safety floor represents 100% healthy headroom bar
  return Math.max(
    0,
    Math.min(100, Math.round((freeBytes / (minFreeBytes * 2)) * 100))
  );
}

function getPhaseStampClass(phase: string): string {
  const normalized = phase.trim().toLowerCase();
  if (normalized === "ready" || normalized === "running") {
    return "stamp";
  }
  if (
    normalized === "provisioning" ||
    normalized === "starting" ||
    normalized === "stopping" ||
    normalized === "upgrading" ||
    normalized === "degraded"
  ) {
    return "stamp stamp-amber";
  }
  if (normalized === "error" || normalized === "failed" || normalized === "revoked") {
    return "stamp stamp-red";
  }
  return "stamp stamp-muted";
}

function getActionMeta(action: SandboxAction): {
  label: string;
  gerund: string;
  title: string;
  description: string;
  confirmLabel: string;
  destructive: boolean;
} {
  switch (action) {
    case "start":
      return {
        label: "Start",
        gerund: "Starting…",
        title: "Start guest sandbox",
        description:
          "Starts the runtime container for this guest bench using its existing persistent volume.",
        confirmLabel: "Confirm start",
        destructive: false,
      };
    case "stop":
      return {
        label: "Stop",
        gerund: "Stopping…",
        title: "Stop guest sandbox",
        description:
          "Stops the running container and disconnects active browser sessions. Persistent /sandbox/data storage is preserved.",
        confirmLabel: "Confirm stop",
        destructive: false,
      };
    case "revoke":
      return {
        label: "Revoke",
        gerund: "Revoking…",
        title: "Revoke active sandbox sessions",
        description:
          "Immediately invalidates active runtime tokens and closes live WebSocket connections for this sandbox. Persistent /sandbox/data storage is preserved.",
        confirmLabel: "Confirm revoke",
        destructive: true,
      };
    case "upgrade":
      return {
        label: "Upgrade",
        gerund: "Upgrading…",
        title: "Upgrade sandbox runtime image",
        description:
          "Recreates the sandbox container on the latest runtime image while preserving /sandbox/data intact.",
        confirmLabel: "Confirm upgrade",
        destructive: false,
      };
  }
}

function isQueuedActionStatus(status?: string): boolean {
  const normalized = (status ?? "").trim().toLowerCase();
  return (
    normalized === "accepted" ||
    normalized === "queued" ||
    normalized === "pending" ||
    normalized === "scheduled" ||
    normalized === "in_progress"
  );
}

function isValidFleetSandbox(value: unknown): value is FleetSandbox {
  if (!value || typeof value !== "object") return false;
  const s = value as Record<string, unknown>;
  return (
    typeof s.sandbox_id === "string" &&
    s.sandbox_id.trim().length > 0 &&
    typeof s.username === "string" &&
    typeof s.role === "string" &&
    typeof s.phase === "string" &&
    typeof s.port === "number" &&
    Number.isFinite(s.port) &&
    typeof s.disk_used_bytes === "number" &&
    Number.isFinite(s.disk_used_bytes) &&
    typeof s.disk_limit_bytes === "number" &&
    Number.isFinite(s.disk_limit_bytes) &&
    typeof s.inodes_used === "number" &&
    Number.isFinite(s.inodes_used) &&
    typeof s.inodes_limit === "number" &&
    Number.isFinite(s.inodes_limit) &&
    typeof s.memory_attached === "boolean" &&
    typeof s.image_current === "boolean" &&
    typeof s.active_ws_connections === "number" &&
    Number.isFinite(s.active_ws_connections)
  );
}

function isValidFleetEdge(value: unknown): value is FleetResponse["edge"] {
  if (!value || typeof value !== "object") return false;
  const e = value as Record<string, unknown>;
  return (
    (e.telemetry_unavailable === undefined || typeof e.telemetry_unavailable === "boolean") &&
    typeof e.tunnel_healthy === "boolean" &&
    typeof e.authelia_healthy === "boolean" &&
    typeof e.proxy_healthy === "boolean" &&
    typeof e.provisioner_healthy === "boolean" &&
    typeof e.egress_proxy_healthy === "boolean" &&
    typeof e.active_connectors === "number" &&
    Number.isFinite(e.active_connectors) &&
    typeof e.caddy_leaf_expires_in_seconds === "number" &&
    Number.isFinite(e.caddy_leaf_expires_in_seconds) &&
    typeof e.connect_gateway_cert_expires_in_seconds === "number" &&
    Number.isFinite(e.connect_gateway_cert_expires_in_seconds)
  );
}

function validateFleetResponse(raw: unknown): FleetResponse | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const cap = obj.capacity;
  if (!cap || typeof cap !== "object") return null;
  const c = cap as Record<string, unknown>;
  if (
    typeof c.active_guests !== "number" ||
    !Number.isFinite(c.active_guests) ||
    typeof c.max_sandboxes !== "number" ||
    !Number.isFinite(c.max_sandboxes) ||
    typeof c.data_free_bytes !== "number" ||
    !Number.isFinite(c.data_free_bytes) ||
    typeof c.data_min_free_bytes !== "number" ||
    !Number.isFinite(c.data_min_free_bytes)
  ) {
    return null;
  }

  if (!isValidFleetEdge(obj.edge)) {
    return null;
  }

  let sandboxes: FleetSandbox[] = [];
  if (obj.sandboxes !== undefined && obj.sandboxes !== null) {
    if (!Array.isArray(obj.sandboxes)) return null;
    if (!obj.sandboxes.every(isValidFleetSandbox)) return null;
    sandboxes = obj.sandboxes;
  }

  return {
    capacity: obj.capacity as FleetResponse["capacity"],
    edge: obj.edge,
    sandboxes,
  };
}

function derivePhaseAfterAction(
  action: SandboxAction,
  responseStatus?: string
): string {
  const cleaned = responseStatus?.trim();
  if (cleaned) return cleaned;
  switch (action) {
    case "start":
      return "running";
    case "stop":
      return "stopped";
    case "revoke":
      return "revoked";
    case "upgrade":
      return "ready";
  }
}

export function AdminFleet({ context }: AdminFleetProps) {
  const isAdminSession = context.session?.role === "admin";

  const [accessDenied, setAccessDenied] = useState<boolean>(!isAdminSession);
  const [deniedMessage, setDeniedMessage] = useState<string>(
    "Administrator privileges are required to view or manage Fleet & Storage telemetry."
  );
  const [fleet, setFleet] = useState<FleetResponse | null>(null);
  const [fetchedAt, setFetchedAt] = useState<Date | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [loading, setLoading] = useState<boolean>(isAdminSession);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [pendingActions, setPendingActions] = useState<
    Map<string, SandboxAction>
  >(() => new Map());
  const [activeDialog, setActiveDialog] = useState<PendingDialogState | null>(
    null
  );
  const [actionOutcome, setActionOutcome] = useState<ActionOutcome | null>(
    null
  );

  const loadGenRef = useRef<number>(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const accessDeniedRef = useRef<boolean>(!isAdminSession);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const dialogTitleId = useId();
  const dialogDescId = useId();

  const abortInFlightLoad = useCallback(() => {
    const active = abortControllerRef.current;
    if (active) {
      active.abort();
      abortControllerRef.current = null;
    }
  }, []);

  const latchAccessDenied = useCallback((message?: string) => {
    abortInFlightLoad();
    loadGenRef.current += 1;
    accessDeniedRef.current = true;
    setAccessDenied(true);
    setDeniedMessage(
      message ||
        "Administrator privileges are required to view or manage Fleet & Storage telemetry."
    );
    setFleet(null);
    setFetchedAt(null);
    setLoading(false);
    setLoadError(null);
    setPendingActions(new Map());
    setActiveDialog(null);
    setActionOutcome(null);
  }, [abortInFlightLoad]);

  // Immediately enforce zero-leak gate if session loses admin role
  useEffect(() => {
    if (!isAdminSession) {
      latchAccessDenied(
        "Administrator privileges are required to view or manage Fleet & Storage telemetry."
      );
    }
  }, [isAdminSession, latchAccessDenied]);

  const loadFleet = useCallback(async () => {
    if (accessDeniedRef.current || !isAdminSession) {
      return;
    }

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const gen = ++loadGenRef.current;

    setLoading(true);
    setLoadError(null);

    try {
      const response = await context.api.getAdminFleet(controller.signal);
      if (
        gen !== loadGenRef.current ||
        accessDeniedRef.current ||
        controller.signal.aborted
      ) {
        return;
      }
      const validated = validateFleetResponse(response);
      if (!validated) {
        setLoadError(
          "Fleet telemetry payload was malformed. Refresh or inspect control-plane logs."
        );
        setLoading(false);
        return;
      }
      setFleet(validated);
      const now = new Date();
      setFetchedAt(now);
      setNowMs(now.getTime());
      setLoading(false);
    } catch (err) {
      if (isAbortError(err) || controller.signal.aborted) {
        return;
      }
      if (isAccessDeniedError(err)) {
        latchAccessDenied(err.userMessage);
        return;
      }
      if (gen !== loadGenRef.current || accessDeniedRef.current) {
        return;
      }
      const message =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to load fleet telemetry. Retry in a moment.";
      setLoadError(message);
      setLoading(false);
    }
  }, [context.api, isAdminSession, latchAccessDenied]);

  // Initial load on mount when admin session is active
  useEffect(() => {
    if (!isAdminSession || accessDeniedRef.current) {
      return;
    }
    void loadFleet();
    return () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
      loadGenRef.current += 1;
    };
  }, [isAdminSession, loadFleet]);

  // Periodic tick to keep relative staleness stamp current
  useEffect(() => {
    if (!fetchedAt || accessDenied) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [fetchedAt, accessDenied]);

  // Sync native <dialog> element cleanly in browsers and jsdom
  useEffect(() => {
    syncDialogOpen(dialogRef.current, activeDialog !== null && !accessDenied);
  }, [activeDialog, accessDenied]);

  const openConfirmDialog = (sandbox: FleetSandbox, action: SandboxAction) => {
    if (accessDeniedRef.current) return;
    if (pendingActions.has(sandbox.sandbox_id)) return;
    setActiveDialog({ sandbox, action });
  };

  const closeConfirmDialog = () => {
    setActiveDialog(null);
  };

  const confirmSandboxAction = async () => {
    if (!activeDialog || accessDeniedRef.current) return;
    const { sandbox, action } = activeDialog;
    const sandboxId = sandbox.sandbox_id;
    const meta = getActionMeta(action);

    setActiveDialog(null);

    // Abort any in-flight Refresh GET and bump generation so stale reads cannot overwrite mutation results
    abortInFlightLoad();
    loadGenRef.current += 1;
    setLoading(false);

    setPendingActions((prev) => {
      const next = new Map(prev);
      next.set(sandboxId, action);
      return next;
    });
    setActionOutcome(null);

    try {
      const result = await context.api.runSandboxAction(sandboxId, {
        action,
        confirm: true,
      });

      if (accessDeniedRef.current) {
        return;
      }

      // Abort any Refresh GET started while this mutation was in flight and clear loading
      // so Refresh never stays stuck disabled on "Refreshing..." (F001)
      abortInFlightLoad();
      loadGenRef.current += 1;
      setLoading(false);

      const queued = isQueuedActionStatus(result?.status);
      if (!queued) {
        const updatedPhase = derivePhaseAfterAction(action, result?.status);
        setFleet((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            sandboxes: prev.sandboxes.map((item) => {
              if (item.sandbox_id !== sandboxId) return item;
              return {
                ...item,
                phase: updatedPhase,
                image_current: action === "upgrade" ? true : item.image_current,
                active_ws_connections:
                  action === "revoke" || action === "stop"
                    ? 0
                    : item.active_ws_connections,
              };
            }),
          };
        });
      }

      const outcomeMessage =
        result?.message?.trim() ||
        (queued
          ? `${meta.label} request accepted for ${sandboxId} (@${sandbox.username}). Refresh to inspect updated telemetry.`
          : `${meta.label} completed for ${sandboxId} (@${sandbox.username}).`);
      setActionOutcome({
        kind: "ok",
        sandboxId,
        action,
        message: outcomeMessage,
      });
      context.notify(outcomeMessage, "ok");
    } catch (err) {
      if (isAccessDeniedError(err)) {
        latchAccessDenied(err.userMessage);
        return;
      }
      if (accessDeniedRef.current) {
        return;
      }
      const message =
        err instanceof ApiError
          ? err.userMessage
          : `Unable to ${action} sandbox ${sandboxId}. Retry in a moment.`;
      setActionOutcome({
        kind: "error",
        sandboxId,
        action,
        message,
      });
      context.notify(message, "error");
    } finally {
      if (!accessDeniedRef.current) {
        setPendingActions((prev) => {
          if (!prev.has(sandboxId)) return prev;
          const next = new Map(prev);
          next.delete(sandboxId);
          return next;
        });
      }
    }
  };

  if (accessDenied || !isAdminSession) {
    return (
      <div className="admin-console-view">
        <div className="ws-head">
          <div>
            <h1>Fleet &amp; Storage</h1>
            <p>Operator capacity gauges and guest sandbox lifecycle controls.</p>
          </div>
        </div>
        <div className="ws-body">
          <section
            className="admin-access-denied"
            role="alert"
            aria-label="Access denied"
          >
            <div className="admin-access-denied-head">
              <h2>Access denied</h2>
              <span className="stamp stamp-red">403 Forbidden</span>
            </div>
            <p>{deniedMessage}</p>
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

  const capacity = fleet?.capacity;
  const edge = fleet?.edge;
  const sandboxes = fleet?.sandboxes ?? [];
  const allEdgeServicesHealthy = Boolean(
    edge &&
      edge.tunnel_healthy &&
      edge.authelia_healthy &&
      edge.proxy_healthy &&
      edge.provisioner_healthy &&
      edge.egress_proxy_healthy
  );

  const activeGuests = capacity?.active_guests ?? 0;
  const maxSandboxes = capacity?.max_sandboxes ?? 0;
  const sandboxPct =
    maxSandboxes > 0
      ? Math.max(0, Math.min(100, Math.round((activeGuests / maxSandboxes) * 100)))
      : 0;
  const sandboxTone = getCapacityTone(activeGuests, maxSandboxes);

  const dataFreeBytes = capacity?.data_free_bytes ?? 0;
  const dataMinFreeBytes = capacity?.data_min_free_bytes ?? 0;
  const dataHeadroomPct = getDataHeadroomPercent(
    dataFreeBytes,
    dataMinFreeBytes
  );
  const dataTone = getDataHeadroomTone(dataFreeBytes, dataMinFreeBytes);

  const dialogMeta = activeDialog ? getActionMeta(activeDialog.action) : null;

  return (
    <div className="admin-console-view">
      <div className="ws-head">
        <h1>Fleet &amp; Storage</h1>
        <div className="ws-actions">
          <RefreshButton loading={loading} onRefresh={loadFleet} />
        </div>
      </div>

      <div className="ws-body">
        <div className="admin-meta-bar">
          <div
            className="admin-staleness"
            data-testid="fleet-staleness"
            aria-live="polite"
          >
            {fetchedAt ? (
              <>
                <span>Telemetry fetched {formatUtcStamp(fetchedAt)}</span>
                <span className="admin-staleness-sep" aria-hidden="true">
                  ·
                </span>
                <span>{formatRelativeAge(fetchedAt, nowMs)}</span>
              </>
            ) : loading ? (
              <span>Loading fleet telemetry…</span>
            ) : (
              <span>No fleet snapshot loaded</span>
            )}
          </div>
        </div>

        {loadError && (
          <div className="inline-alert error" role="alert">
            {loadError}
          </div>
        )}

        {actionOutcome && (
          <div
            className={`inline-alert ${actionOutcome.kind}`}
            role={actionOutcome.kind === "error" ? "alert" : "status"}
            aria-live="polite"
          >
            {actionOutcome.message}
          </div>
        )}

        {capacity && (
          <section
            className="fleet-gauges"
            aria-label="Fleet capacity and storage headroom"
          >
            <article className="fleet-gauge-card">
              <div className="fleet-gauge-top">
                <h2 className="fleet-gauge-title">Sandbox Capacity</h2>
                <span
                  className={
                    sandboxTone === "danger"
                      ? "stamp stamp-red"
                      : sandboxTone === "warn"
                        ? "stamp stamp-amber"
                        : "stamp"
                  }
                >
                  {sandboxTone === "danger"
                    ? "At limit"
                    : sandboxTone === "warn"
                      ? "High load"
                      : "Healthy"}
                </span>
              </div>
              <div className="fleet-gauge-readout">
                <span className="fleet-gauge-primary">
                  {activeGuests} / {maxSandboxes}
                </span>
                <span className="fleet-gauge-pct">{sandboxPct}% used</span>
              </div>
              <div
                className={`fleet-progressbar${sandboxTone !== "ok" ? ` ${sandboxTone}` : ""}`}
                role="progressbar"
                aria-label="Active guest sandboxes capacity"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={sandboxPct}
                aria-valuetext={`${activeGuests} of ${maxSandboxes} sandboxes (${sandboxPct}%)`}
              >
                <span
                  className="fleet-progressbar-fill"
                  style={{ width: `${sandboxPct}%` }}
                />
              </div>
              <p className="fleet-gauge-sub">
                max_sandboxes ceiling: {maxSandboxes} concurrent guest runtimes
              </p>
            </article>

            <article className="fleet-gauge-card">
              <div className="fleet-gauge-top">
                <h2 className="fleet-gauge-title">Guest storage headroom</h2>
                <span
                  className={
                    dataTone === "danger"
                      ? "stamp stamp-red"
                      : dataTone === "warn"
                        ? "stamp stamp-amber"
                        : "stamp"
                  }
                >
                  {dataTone === "danger"
                    ? "Low headroom"
                    : dataTone === "warn"
                      ? "Watch floor"
                      : "Healthy"}
                </span>
              </div>
              <div className="fleet-gauge-readout">
                <span className="fleet-gauge-primary">
                  {formatBytes(dataFreeBytes)} free
                </span>
                <span className="fleet-gauge-pct">
                  {dataHeadroomPct}% of target
                </span>
              </div>
              <div
                className={`fleet-progressbar${dataTone !== "ok" ? ` ${dataTone}` : ""}`}
                role="progressbar"
                aria-label="Guest storage headroom"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={dataHeadroomPct}
                aria-valuetext={`${formatBytes(dataFreeBytes)} free (minimum floor ${formatBytes(dataMinFreeBytes)})`}
              >
                <span
                  className="fleet-progressbar-fill"
                  style={{ width: `${dataHeadroomPct}%` }}
                />
              </div>
              <p className="fleet-gauge-sub">
                Minimum {formatBytes(dataMinFreeBytes)} · Target {formatBytes(2 * dataMinFreeBytes)}
              </p>
            </article>
          </section>
        )}

        {edge?.telemetry_unavailable && (
          <section className="fleet-edge-card" aria-label="Edge and control-plane readiness">
            <h2>Edge telemetry unavailable</h2>
            <p>Provisioner {edge.provisioner_healthy ? "healthy" : "degraded"}. See System health for individual checks.</p>
          </section>
        )}
        {edge && !edge.telemetry_unavailable && (
          <section
            className="fleet-edge-card"
            data-testid="fleet-edge-card"
            aria-label="Edge and control-plane readiness"
          >
            <div className="fleet-table-head">
              <h2>Edge &amp; Daemon Readiness</h2>
              <span
                className={
                  allEdgeServicesHealthy ? "stamp" : "stamp stamp-amber"
                }
              >
                {allEdgeServicesHealthy
                  ? "All Healthy"
                  : !edge.tunnel_healthy
                    ? "Ingress Degraded"
                    : "Daemons Degraded"}
              </span>
            </div>
            <div className="fleet-edge-grid">
              <div className="fleet-edge-kv">
                <span className="fleet-edge-k">Cloudflare Tunnel</span>
                <span className="fleet-edge-v">
                  <span
                    className={
                      edge.tunnel_healthy ? "stamp" : "stamp stamp-red"
                    }
                  >
                    {edge.tunnel_healthy ? "Healthy" : "Degraded"}
                  </span>
                  <span className="mono-muted tabular">
                    {edge.active_connectors} {edge.active_connectors === 1 ? "connector" : "connectors"}
                  </span>
                </span>
              </div>
              <div className="fleet-edge-kv">
                <span className="fleet-edge-k">Caddy TLS Leaf</span>
                <span className="fleet-edge-v tabular">
                  Expires in{" "}
                  {formatDurationSeconds(edge.caddy_leaf_expires_in_seconds)}
                </span>
              </div>
              <div className="fleet-edge-kv">
                <span className="fleet-edge-k">Connect Gateway Cert</span>
                <span className="fleet-edge-v tabular">
                  <span
                    className={
                      edge.connect_gateway_cert_expires_in_seconds <= 0
                        ? "stamp stamp-red"
                        : edge.connect_gateway_cert_expires_in_seconds <= 4 * 3600
                          ? "stamp stamp-amber"
                          : "stamp"
                    }
                  >
                    {formatDurationSeconds(
                      edge.connect_gateway_cert_expires_in_seconds
                    )}
                  </span>
                </span>
              </div>
              <div className="fleet-edge-kv">
                <span className="fleet-edge-k">Core Services</span>
                <span className="fleet-edge-services">
                  <span
                    className={
                      edge.authelia_healthy ? "stamp" : "stamp stamp-red"
                    }
                  >
                    Authelia
                  </span>
                  <span
                    className={edge.proxy_healthy ? "stamp" : "stamp stamp-red"}
                  >
                    bench-proxy
                  </span>
                  <span
                    className={
                      edge.provisioner_healthy ? "stamp" : "stamp stamp-red"
                    }
                  >
                    bench-provisioner
                  </span>
                  <span
                    className={
                      edge.egress_proxy_healthy ? "stamp" : "stamp stamp-red"
                    }
                  >
                    bench-egress
                  </span>
                </span>
              </div>
            </div>
          </section>
        )}

        <section
          className="fleet-table-card"
          aria-label="Guest sandboxes"
        >
          <div className="fleet-table-head">
            <h2>Guest Sandboxes</h2>
            <span className="mono-muted tabular">
              {fleet ? `${sandboxes.length} total` : "—"}
            </span>
          </div>

          {!loadError && !loading && fleet !== null && sandboxes.length === 0 ? (
            <div className="admin-empty-state">
              <h3>No guest sandboxes provisioned</h3>
              <p>
                Provisioned guest benches will appear here with disk, inode,
                image currency, and lifecycle controls.
              </p>
              <button
                type="button"
                className="btn"
                onClick={() => void loadFleet()}
              >
                Refresh fleet
              </button>
            </div>
          ) : sandboxes.length > 0 ? (
            <div className="fleet-table-wrap">
              <table className="fleet-table">
                <thead>
                  <tr>
                    <th scope="col">Owner</th>
                    <th scope="col">Sandbox</th>
                    <th scope="col">Status</th>
                    <th scope="col">Storage &amp; Inodes</th>
                    <th scope="col">Image</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sandboxes.map((sbx) => {
                    const diskPct =
                      sbx.disk_limit_bytes > 0
                        ? Math.min(
                            100,
                            Math.round(
                              (sbx.disk_used_bytes / sbx.disk_limit_bytes) * 100
                            )
                          )
                        : 0;
                    const diskTone = getCapacityTone(
                      sbx.disk_used_bytes,
                      sbx.disk_limit_bytes
                    );
                    const pendingAction = pendingActions.get(sbx.sandbox_id);
                    const isPending = pendingAction !== undefined;

                    return (
                      <tr key={sbx.sandbox_id} data-sandbox-id={sbx.sandbox_id}>
                        <td data-label="Owner">
                          <div className="fleet-cell-stack">
                            <span className="fleet-owner-name">
                              @{sbx.username}
                            </span>
                            <span className="fleet-mono-sub">
                              {sbx.role}
                              {sbx.memory_attached ? " · memory attached" : ""}
                            </span>
                          </div>
                        </td>
                        <td data-label="Sandbox">
                          <div className="fleet-cell-stack">
                            <span className="fleet-mono-line">
                              {sbx.sandbox_id}
                            </span>
                            <span className="fleet-mono-sub">
                              port {sbx.port} · {sbx.active_ws_connections} ws
                            </span>
                          </div>
                        </td>
                        <td data-label="Status">
                          <span className={getPhaseStampClass(sbx.phase)}>
                            {sbx.phase}
                          </span>
                        </td>
                        <td data-label="Storage & Inodes">
                          <div className="fleet-cell-stack">
                            <span className="fleet-mono-line">
                              {formatBytes(sbx.disk_used_bytes)} /{" "}
                              {formatBytes(sbx.disk_limit_bytes)} ({diskPct}%)
                            </span>
                            <div
                              className={`fleet-mini-meter${diskTone !== "ok" ? ` ${diskTone}` : ""}`}
                              aria-hidden="true"
                            >
                              <span
                                className="fleet-mini-meter-fill"
                                style={{ width: `${diskPct}%` }}
                              />
                            </div>
                            <span className="fleet-mono-sub">
                              {formatInodes(sbx.inodes_used)} /{" "}
                              {formatInodes(sbx.inodes_limit)} inodes
                            </span>
                          </div>
                        </td>
                        <td data-label="Image">
                          <span
                            className={
                              sbx.image_current ? "stamp" : "stamp stamp-amber"
                            }
                          >
                            {sbx.image_current ? "Current" : "Update available"}
                          </span>
                        </td>
                        <td data-label="Actions">
                          <div className="fleet-actions-group">
                            {(
                              ["start", "stop", "revoke", "upgrade"] as const
                            ).map((action) => {
                              if (action === "upgrade" && context.bench?.runtime?.ui?.capabilities?.host_managed_guests) return null;
                              const meta = getActionMeta(action);
                              const isThisActionPending =
                                pendingAction === action;
                              const btnClass =
                                action === "revoke"
                                  ? "fleet-action-btn is-danger"
                                  : action === "upgrade" && !sbx.image_current
                                    ? "fleet-action-btn is-primary"
                                    : "fleet-action-btn";

                              return (
                                <button
                                  key={action}
                                  type="button"
                                  className={btnClass}
                                  disabled={isPending}
                                  aria-busy={
                                    isThisActionPending ? "true" : undefined
                                  }
                                  aria-label={`${meta.label} @${sbx.username}'s sandbox ${sbx.sandbox_id}`}
                                  onClick={() => openConfirmDialog(sbx, action)}
                                >
                                  {isThisActionPending
                                    ? meta.gerund
                                    : meta.label}
                                </button>
                              );
                            })}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      </div>

      {/* Native <dialog> Confirmation for Start / Stop / Revoke / Upgrade */}
      <dialog
        ref={dialogRef}
        className="dialog dialog-sm"
        aria-labelledby={dialogTitleId}
        aria-describedby={dialogDescId}
        onCancel={(event) => {
          event.preventDefault();
          closeConfirmDialog();
        }}
      >
        <div className="dialog-shell">
          <div className="dialog-head">
            <h2 id={dialogTitleId}>
              {dialogMeta ? dialogMeta.title : "Confirm sandbox action"}
            </h2>
            <button
              type="button"
              className="btn btn-sm"
              onClick={closeConfirmDialog}
              aria-label="Close confirmation dialog"
            >
              Close
            </button>
          </div>
          <div className="dialog-body">
            <p id={dialogDescId}>
              {dialogMeta?.description ??
                "Confirm this operator action before dispatching to the control plane."}
            </p>
            {activeDialog && (
              <div className="fleet-dialog-meta">
                <span>Owner: @{activeDialog.sandbox.username}</span>
                <span>Sandbox: {activeDialog.sandbox.sandbox_id}</span>
                <span>Current phase: {activeDialog.sandbox.phase}</span>
                <span>Action: {activeDialog.action}</span>
              </div>
            )}
          </div>
          <div className="dialog-foot">
            <button
              type="button"
              className="btn"
              onClick={closeConfirmDialog}
            >
              Cancel
            </button>
            <button
              type="button"
              className={
                dialogMeta?.destructive ? "btn btn-danger" : "btn btn-primary"
              }
              onClick={() => void confirmSandboxAction()}
            >
              {dialogMeta?.confirmLabel ?? "Confirm"}
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}

export default AdminFleet;
