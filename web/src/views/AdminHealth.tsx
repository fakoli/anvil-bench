import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  type AdminHealthResponse,
  type BackupHealthSummary,
  type HealthProbeResult,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./AdminFleet.css";

export interface AdminHealthProps {
  context: WorkspaceSlotContext;
}

interface ExtendedHealthProbe extends HealthProbeResult {
  latency_ms?: number;
  seconds_to_expiry?: number;
  active_connectors?: number;
  restart_window?: boolean;
  error_code?: string;
}

type NormalizedHealthLevel = "healthy" | "degraded" | "unavailable";

interface ProbeSpec {
  id: string;
  label: string;
  aliases: string[];
}

const EDGE_PROBE_SPECS: ProbeSpec[] = [
  {
    id: "cloudflare_tunnel",
    label: "Cloudflare Tunnel",
    aliases: ["cloudflare_tunnel", "cloudflare-tunnel", "tunnel", "cloudflared"],
  },
  {
    id: "caddy_leaf_cert",
    label: "Caddy TLS Leaf",
    aliases: ["caddy_leaf_cert", "caddy-leaf-cert", "caddy_tls", "caddy"],
  },
  {
    id: "connect_gateway_cert",
    label: "Connect 24h Cert Restart Window",
    aliases: [
      "connect_gateway_cert",
      "connect-gateway-cert",
      "connect_cert",
      "connect",
    ],
  },
  {
    id: "authelia",
    label: "Authelia",
    aliases: ["authelia", "authelia_health"],
  },
];

const DAEMON_PROBE_SPECS: ProbeSpec[] = [
  {
    id: "bench-proxy",
    label: "bench-proxy",
    aliases: ["bench-proxy", "bench_proxy", "proxy"],
  },
  {
    id: "bench-egress",
    label: "bench-egress",
    aliases: [
      "bench-egress",
      "bench_egress",
      "bench-egress-proxy",
      "bench_egress_proxy",
      "egress",
    ],
  },
  {
    id: "bench-api",
    label: "bench-api",
    aliases: ["bench-api", "bench_api", "api"],
  },
  {
    id: "bench-provisioner",
    label: "bench-provisioner",
    aliases: ["bench-provisioner", "bench_provisioner", "provisioner"],
  },
];

// Curated, secret-free plain-language messages for known internal/health error codes.
// Raw probe.error strings or stack traces are never rendered in the UI.
const SAFE_ERROR_CODE_MESSAGES: Record<string, string> = {
  invalid_config: "Probe configuration is incomplete on the host.",
  timeout: "Health probe timed out before responding.",
  canceled: "Health probe was canceled before completion.",
  dial_failed: "Unable to establish a connection to the target endpoint.",
  tls_failed: "TLS handshake failed during certificate verification.",
  bad_status: "Service returned an unexpected health status code.",
  malformed_response: "Service returned an unreadable health payload.",
  response_too_large: "Health response exceeded the safety size limit.",
  read_failed: "Connection closed while reading health telemetry.",
  no_connectors: "No active Cloudflare Tunnel connectors are currently registered.",
  degraded_tunnel: "Tunnel is online with fewer active connectors than expected.",
  cert_expired: "TLS certificate has expired and requires immediate renewal.",
  cert_expiring: "TLS certificate is approaching expiration or restart window.",
  cert_not_yet_valid: "TLS certificate validity window has not started yet.",
  cert_invalid: "TLS certificate failed validation checks.",
  no_peer_cert: "Target did not present a verifiable TLS certificate.",
  panic: "Health probe encountered an internal check failure.",
};

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function normalizeHealthLevel(status?: string): NormalizedHealthLevel {
  const normalized = (status ?? "").trim().toLowerCase();
  if (
    normalized === "healthy" ||
    normalized === "ok" ||
    normalized === "ready" ||
    normalized === "verified"
  ) {
    return "healthy";
  }
  if (
    normalized === "degraded" ||
    normalized === "expiring" ||
    normalized === "warn" ||
    normalized === "warning"
  ) {
    return "degraded";
  }
  return "unavailable";
}

function getLevelLabel(level: NormalizedHealthLevel): string {
  switch (level) {
    case "healthy":
      return "Healthy";
    case "degraded":
      return "Degraded";
    case "unavailable":
      return "Unavailable";
  }
}

function getLevelStampClass(level: NormalizedHealthLevel): string {
  switch (level) {
    case "healthy":
      return "stamp";
    case "degraded":
      return "stamp stamp-amber";
    case "unavailable":
      return "stamp stamp-red";
  }
}

function formatUtcStamp(date: Date): string {
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss} UTC`;
}

function formatIsoTimestamp(iso?: string): string {
  if (!iso) return "Not recorded";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return "Not recorded";
  const yyyy = parsed.getUTCFullYear();
  const mon = String(parsed.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(parsed.getUTCDate()).padStart(2, "0");
  return `${yyyy}-${mon}-${dd} ${formatUtcStamp(parsed)}`;
}

function formatRelativeAge(date: Date, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((nowMs - date.getTime()) / 1000));
  if (diffSec < 5) return "Just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 48) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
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

function buildSafeProbeSummary(
  probe: ExtendedHealthProbe | null,
  level: NormalizedHealthLevel
): string {
  if (!probe) {
    return "Probe telemetry was not reported by the control API.";
  }
  const code = (probe.error_code ?? "").trim().toLowerCase();
  if (code && SAFE_ERROR_CODE_MESSAGES[code]) {
    return SAFE_ERROR_CODE_MESSAGES[code];
  }
  if (probe.restart_window) {
    return "Certificate is inside the Connect 24h restart window; schedule a clean restart.";
  }
  if (level === "healthy") {
    return "Operational and responding within configured thresholds.";
  }
  if (level === "degraded") {
    return "Service reported degraded health. Review host service telemetry.";
  }
  return "Service probe is currently unavailable. Inspect host service logs for details.";
}

function isValidHealthProbe(value: unknown): value is ExtendedHealthProbe {
  if (!value || typeof value !== "object") return false;
  const p = value as Record<string, unknown>;
  if (
    typeof p.name !== "string" ||
    p.name.trim().length === 0 ||
    typeof p.status !== "string"
  ) {
    return false;
  }
  if (p.error_code !== undefined && typeof p.error_code !== "string") {
    return false;
  }
  if (p.checked_at !== undefined && typeof p.checked_at !== "string") {
    return false;
  }
  if (
    p.latency_ms !== undefined &&
    (typeof p.latency_ms !== "number" || !Number.isFinite(p.latency_ms))
  ) {
    return false;
  }
  if (
    p.seconds_to_expiry !== undefined &&
    (typeof p.seconds_to_expiry !== "number" ||
      !Number.isFinite(p.seconds_to_expiry))
  ) {
    return false;
  }
  if (
    p.active_connectors !== undefined &&
    (typeof p.active_connectors !== "number" ||
      !Number.isFinite(p.active_connectors))
  ) {
    return false;
  }
  if (
    p.restart_window !== undefined &&
    typeof p.restart_window !== "boolean"
  ) {
    return false;
  }
  return true;
}

function validateHealthResponse(raw: unknown): AdminHealthResponse | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.status !== "string") return null;

  let probes: ExtendedHealthProbe[] = [];
  if (obj.probes !== undefined && obj.probes !== null) {
    if (!Array.isArray(obj.probes)) return null;
    if (!obj.probes.every(isValidHealthProbe)) return null;
    probes = obj.probes;
  }

  let backup: BackupHealthSummary | undefined;
  if (obj.backup !== undefined && obj.backup !== null) {
    if (typeof obj.backup !== "object") return null;
    const b = obj.backup as Record<string, unknown>;
    if (typeof b.healthy !== "boolean" || typeof b.status !== "string") {
      return null;
    }
    if (b.method !== undefined && typeof b.method !== "string") {
      return null;
    }
    if (
      b.last_snapshot_id !== undefined &&
      typeof b.last_snapshot_id !== "string"
    ) {
      return null;
    }
    if (
      b.last_snapshot_at !== undefined &&
      b.last_snapshot_at !== null &&
      typeof b.last_snapshot_at !== "string"
    ) {
      return null;
    }
    if (
      b.last_verified_at !== undefined &&
      b.last_verified_at !== null &&
      typeof b.last_verified_at !== "string"
    ) {
      return null;
    }
    if (
      b.preserves_data_dir !== undefined &&
      typeof b.preserves_data_dir !== "boolean"
    ) {
      return null;
    }
    backup = {
      healthy: b.healthy,
      status: b.status,
      method: b.method,
      last_snapshot_id: b.last_snapshot_id,
      last_snapshot_at:
        typeof b.last_snapshot_at === "string" ? b.last_snapshot_at : undefined,
      last_verified_at:
        typeof b.last_verified_at === "string" ? b.last_verified_at : undefined,
      preserves_data_dir: b.preserves_data_dir,
    };
  }

  return {
    status: obj.status,
    checked_at: typeof obj.checked_at === "string" ? obj.checked_at : "",
    probes,
    backup,
  };
}

function matchProbe(
  spec: ProbeSpec,
  probes: ExtendedHealthProbe[]
): ExtendedHealthProbe | null {
  const aliasSet = new Set(spec.aliases.map((a) => a.toLowerCase()));
  for (const probe of probes) {
    const normalized = (probe.name ?? "").trim().toLowerCase();
    if (aliasSet.has(normalized)) {
      return probe;
    }
  }
  return null;
}

export function AdminHealth({ context }: AdminHealthProps) {
  const isAdminSession = context.session?.role === "admin";

  const [accessDenied, setAccessDenied] = useState<boolean>(!isAdminSession);
  const [deniedMessage, setDeniedMessage] = useState<string>(
    "Administrator privileges are required to view Edge & Cert Health telemetry."
  );
  const [health, setHealth] = useState<AdminHealthResponse | null>(null);
  const [fetchedAt, setFetchedAt] = useState<Date | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [loading, setLoading] = useState<boolean>(isAdminSession);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadGenRef = useRef<number>(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const accessDeniedRef = useRef<boolean>(!isAdminSession);

  const latchAccessDenied = useCallback((message?: string) => {
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    loadGenRef.current += 1;
    accessDeniedRef.current = true;
    setAccessDenied(true);
    setDeniedMessage(
      message ||
        "Administrator privileges are required to view Edge & Cert Health telemetry."
    );
    setHealth(null);
    setFetchedAt(null);
    setLoading(false);
    setLoadError(null);
  }, []);

  useEffect(() => {
    if (!isAdminSession) {
      latchAccessDenied(
        "Administrator privileges are required to view Edge & Cert Health telemetry."
      );
    }
  }, [isAdminSession, latchAccessDenied]);

  const loadHealth = useCallback(async () => {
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
      const response = await context.api.getAdminHealth(controller.signal);
      if (
        gen !== loadGenRef.current ||
        accessDeniedRef.current ||
        controller.signal.aborted
      ) {
        return;
      }
      const validated = validateHealthResponse(response);
      if (!validated) {
        setLoadError(
          "Health probe telemetry payload was malformed. Refresh or inspect control-plane logs."
        );
        setLoading(false);
        return;
      }
      setHealth(validated);
      const now = new Date();
      setFetchedAt(now);
      setNowMs(now.getTime());
      setLoading(false);
    } catch (err) {
      if (isAbortError(err) || controller.signal.aborted) {
        return;
      }
      if (err instanceof ApiError && err.status === 403) {
        latchAccessDenied(err.userMessage);
        return;
      }
      if (gen !== loadGenRef.current || accessDeniedRef.current) {
        return;
      }
      const message =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to load edge and certificate health probes. Retry in a moment.";
      setLoadError(message);
      setLoading(false);
    }
  }, [context.api, isAdminSession, latchAccessDenied]);

  useEffect(() => {
    if (!isAdminSession || accessDeniedRef.current) {
      return;
    }
    void loadHealth();
    return () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
      loadGenRef.current += 1;
    };
  }, [isAdminSession, loadHealth]);

  useEffect(() => {
    if (!fetchedAt || accessDenied) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [fetchedAt, accessDenied]);

  if (accessDenied || !isAdminSession) {
    return (
      <div className="admin-console-view">
        <div className="ws-head">
          <div>
            <h1>Edge &amp; Cert Health</h1>
            <p>
              Tunnel ingress, TLS leaf expiry, Connect 24h cert window, daemons,
              and verified backup drills.
            </p>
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

  const probes = (health?.probes ?? []) as ExtendedHealthProbe[];
  const overallLevel: NormalizedHealthLevel = health
    ? normalizeHealthLevel(health.status)
    : "unavailable";

  const matchedNames = new Set<string>();
  const edgeCards = EDGE_PROBE_SPECS.map((spec) => {
    const found = matchProbe(spec, probes);
    if (found) matchedNames.add(found.name.toLowerCase());
    return { spec, probe: found };
  });
  const daemonCards = DAEMON_PROBE_SPECS.map((spec) => {
    const found = matchProbe(spec, probes);
    if (found) matchedNames.add(found.name.toLowerCase());
    return { spec, probe: found };
  });
  const extraProbes = probes.filter(
    (p) => !matchedNames.has((p.name ?? "").toLowerCase())
  );

  const backup: BackupHealthSummary | undefined = health?.backup;
  const backupLevel: NormalizedHealthLevel = backup
    ? backup.healthy
      ? normalizeHealthLevel(backup.status || "healthy")
      : normalizeHealthLevel(backup.status || "unavailable")
    : "unavailable";

  const checkedDate = health?.checked_at ? new Date(health.checked_at) : null;
  const validCheckedDate =
    checkedDate && !Number.isNaN(checkedDate.getTime()) ? checkedDate : null;

  const renderProbeCard = (
    key: string,
    title: string,
    probeKey: string,
    probe: ExtendedHealthProbe | null
  ) => {
    const level: NormalizedHealthLevel = probe
      ? normalizeHealthLevel(probe.status)
      : "unavailable";
    const cardTone =
      level === "degraded"
        ? " is-degraded"
        : level === "unavailable"
          ? " is-unavailable"
          : "";

    return (
      <article
        key={key}
        className={`health-probe-card${cardTone}`}
        data-probe={probeKey}
      >
        <div className="health-probe-head">
          <div>
            <h3 className="health-probe-title">{title}</h3>
            {probeKey.toLowerCase() !== title.toLowerCase() && (
              <span className="health-probe-key">{probeKey}</span>
            )}
          </div>
          <span className={getLevelStampClass(level)}>
            {getLevelLabel(level)}
          </span>
        </div>
        <p className="health-probe-summary">
          {buildSafeProbeSummary(probe, level)}
        </p>
        <div className="health-probe-meta">
          {typeof probe?.active_connectors === "number" && (
            <span>Connectors: {probe.active_connectors}</span>
          )}
          {typeof probe?.seconds_to_expiry === "number" && (
            <span>
              Expires in: {formatDurationSeconds(probe.seconds_to_expiry)}
            </span>
          )}
          {typeof probe?.restart_window === "boolean" && (
            <span>
              Restart window:{" "}
              {probe.restart_window ? "Active (action needed)" : "Clear"}
            </span>
          )}
          {typeof probe?.latency_ms === "number" && (
            <span>Latency: {probe.latency_ms} ms</span>
          )}
          {probe?.checked_at && (
            <span>Checked: {formatIsoTimestamp(probe.checked_at)}</span>
          )}
        </div>
      </article>
    );
  };

  return (
    <div className="admin-console-view">
      <div className="ws-head">
        <div>
          <h1>Edge &amp; Cert Health</h1>
          <p>
            Cloudflare Tunnel, Caddy TLS leaf, Connect 24h cert restart window,
            Authelia, daemon liveness, and latest verified backup drill.
          </p>
        </div>
        <div className="ws-actions">
          {health && (
            <span className={getLevelStampClass(overallLevel)}>
              Overall: {getLevelLabel(overallLevel)}
            </span>
          )}
          <button
            type="button"
            className="btn"
            onClick={() => void loadHealth()}
            disabled={loading}
            aria-busy={loading ? "true" : undefined}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <div className="ws-body">
        <div className="admin-meta-bar">
          <div
            className="admin-staleness"
            data-testid="health-staleness"
            aria-live="polite"
          >
            {validCheckedDate ? (
              <>
                <span>
                  Probes checked {formatUtcStamp(validCheckedDate)}
                </span>
                <span className="admin-staleness-sep" aria-hidden="true">
                  ·
                </span>
                <span>{formatRelativeAge(validCheckedDate, nowMs)}</span>
              </>
            ) : fetchedAt ? (
              <>
                <span>Fetched {formatUtcStamp(fetchedAt)}</span>
                <span className="admin-staleness-sep" aria-hidden="true">
                  ·
                </span>
                <span>{formatRelativeAge(fetchedAt, nowMs)}</span>
              </>
            ) : loading ? (
              <span>Running health probes…</span>
            ) : (
              <span>No health snapshot loaded</span>
            )}
          </div>
        </div>

        {loadError && (
          <div className="inline-alert error" role="alert">
            {loadError}
          </div>
        )}

        {health && (
          <>
            <section className="card" aria-label="Edge ingress and certificates">
              <div className="card-head">
                <h2>Edge Ingress, Certificates &amp; Identity</h2>
                <span className="mono-muted">4 probes</span>
              </div>
              <div className="health-probe-grid">
                {edgeCards.map(({ spec, probe }) =>
                  renderProbeCard(spec.id, spec.label, spec.id, probe)
                )}
              </div>
            </section>

            <section className="card" aria-label="Control-plane daemon liveness">
              <div className="card-head">
                <h2>Control-Plane Daemon Liveness</h2>
                <span className="mono-muted">
                  {daemonCards.length + extraProbes.length} daemons
                </span>
              </div>
              <div className="health-probe-grid">
                {daemonCards.map(({ spec, probe }) =>
                  renderProbeCard(spec.id, spec.label, spec.id, probe)
                )}
                {extraProbes.map((probe) =>
                  renderProbeCard(probe.name, probe.name, probe.name, probe)
                )}
              </div>
            </section>

            <section className="card" aria-label="Latest verified backup drill">
              <div className="card-head">
                <h2>Latest Verified Backup Drill</h2>
                <span className={getLevelStampClass(backupLevel)}>
                  {getLevelLabel(backupLevel)}
                </span>
              </div>
              {backup ? (
                <div className="health-backup-grid">
                  <div className="health-backup-kv">
                    <span className="health-backup-k">Method</span>
                    <span className="health-backup-v">
                      {backup.method?.trim()
                        ? backup.method
                        : !backup.healthy || backupLevel === "unavailable"
                          ? "Unavailable"
                          : "Not recorded"}
                    </span>
                  </div>
                  <div className="health-backup-kv">
                    <span className="health-backup-k">Snapshot ID</span>
                    <span className="health-backup-v">
                      {backup.last_snapshot_id?.trim()
                        ? backup.last_snapshot_id
                        : "Unavailable"}
                    </span>
                  </div>
                  <div className="health-backup-kv">
                    <span className="health-backup-k">Last Verified Drill</span>
                    <span className="health-backup-v">
                      {formatIsoTimestamp(backup.last_verified_at)}
                    </span>
                  </div>
                  <div className="health-backup-kv">
                    <span className="health-backup-k">Data Integrity</span>
                    <span className="health-backup-v">
                      {backup.preserves_data_dir === true
                        ? "Verified (/sandbox/data preserved)"
                        : backup.preserves_data_dir === false
                          ? "Check required"
                          : !backup.healthy || backupLevel === "unavailable"
                            ? "Unavailable"
                            : "Not recorded"}
                    </span>
                  </div>
                </div>
              ) : (
                <p className="muted">
                  No verified backup drill record is available yet.
                </p>
              )}
            </section>
          </>
        )}
      </div>
    </div>
  );
}

export default AdminHealth;
