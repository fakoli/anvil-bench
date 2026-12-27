import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import {
  ApiError,
  type BenchSummary,
  type BenchesResponse,
  type InviteRecord,
  type StorageMetrics,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./Benches.css";

export interface BenchesProps {
  context: WorkspaceSlotContext;
}

const BYTES_PER_GIB = 1024 * 1024 * 1024;
const SAFE_JOIN_PATH_RE =
  /^\/_anvil\/join\/([a-zA-Z0-9._-]+)\/([a-zA-Z0-9._~-]+)$/;

const TTL_OPTIONS: Array<{ label: string; seconds: number }> = [
  { label: "1 hour", seconds: 3600 },
  { label: "24 hours", seconds: 86400 },
  { label: "7 days", seconds: 604800 },
];

/**
 * Strictly validates that an invite join path is a safe same-origin two-segment
 * relative path under /_anvil/join/<sandbox_id>/<token>, rejecting protocol-relative
 * //, backslashes, dot segments (. / ..), query/fragment, control chars, whitespace,
 * and javascript: schemes.
 */
export function isSafeJoinPath(path: string): boolean {
  if (!path || typeof path !== "string") {
    return false;
  }
  if (
    path.trim() !== path ||
    path.startsWith("//") ||
    path.includes("\\") ||
    /[\s\u0000-\u001f\u007f?#]/.test(path) ||
    /javascript:/i.test(path)
  ) {
    return false;
  }
  const match = SAFE_JOIN_PATH_RE.exec(path);
  if (!match) {
    return false;
  }
  const [, sandboxSegment, tokenSegment] = match;
  if (
    sandboxSegment === "." ||
    sandboxSegment === ".." ||
    tokenSegment === "." ||
    tokenSegment === ".."
  ) {
    return false;
  }
  return true;
}

export function buildInviteUrl(joinPath: string): string | null {
  if (!isSafeJoinPath(joinPath)) {
    return null;
  }
  const origin =
    typeof window !== "undefined" &&
    window.location?.origin &&
    window.location.origin !== "null"
      ? window.location.origin
      : "https://bench.example.test";
  return `${origin}${joinPath}`;
}

function formatGiB(bytes: number): string {
  const safe = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const gib = safe / BYTES_PER_GIB;
  if (Math.abs(gib - Math.round(gib)) < 0.005 && gib >= 1) {
    return `${Math.round(gib)} GiB`;
  }
  return `${gib.toFixed(1)} GiB`;
}

function formatInodes(count: number): string {
  const safe = Number.isFinite(count) && count > 0 ? Math.round(count) : 0;
  if (safe >= 100_000) {
    return `${Math.floor(safe / 1000)}k`;
  }
  if (safe >= 1000) {
    return `${(safe / 1000).toFixed(1)}k`;
  }
  return `${safe}`;
}

function computePercent(used: number, limit: number): number {
  if (!Number.isFinite(used) || !Number.isFinite(limit) || limit <= 0) {
    return 0;
  }
  return Math.min(100, Math.max(0, Math.round((used / limit) * 100)));
}

function meterSeverity(percent: number): "" | "warn" | "danger" {
  if (percent >= 90) return "danger";
  if (percent >= 75) return "warn";
  return "";
}

function statusStampClass(status: string): string {
  const normalized = status.trim().toLowerCase();
  if (
    normalized === "ready" ||
    normalized === "active" ||
    normalized === "running"
  ) {
    return "stamp";
  }
  if (
    normalized === "provisioning" ||
    normalized === "starting" ||
    normalized === "upgrading"
  ) {
    return "stamp stamp-amber";
  }
  if (
    normalized === "stopped" ||
    normalized === "error" ||
    normalized === "unavailable" ||
    normalized === "revoked"
  ) {
    return "stamp stamp-red";
  }
  return "stamp stamp-muted";
}

function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function toPlainError(
  err: unknown,
  fallback: string
): {
  status: number | null;
  message: string;
} {
  if (err instanceof ApiError) {
    return { status: err.status, message: err.userMessage };
  }
  return { status: null, message: fallback };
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

interface StorageMetersProps {
  storage: StorageMetrics;
  scopeLabel: string;
}

function StorageMeters({ storage, scopeLabel }: StorageMetersProps) {
  const bytesPct = computePercent(storage.used_bytes, storage.limit_bytes);
  const inodesPct = computePercent(storage.used_inodes, storage.limit_inodes);
  const bytesSeverity = meterSeverity(bytesPct);
  const inodesSeverity = meterSeverity(inodesPct);

  const usedGiB = formatGiB(storage.used_bytes);
  const limitGiB = formatGiB(storage.limit_bytes);
  const usedInodes = formatInodes(storage.used_inodes);
  const limitInodes = formatInodes(storage.limit_inodes);

  return (
    <div className="bench-meters">
      <div className="bench-meter-item">
        <div className="bench-meter-header">
          <span className="bench-meter-label">Volume Storage</span>
          <span
            className={`bench-meter-value${bytesSeverity ? ` ${bytesSeverity}` : ""}`}
          >
            {usedGiB} / {limitGiB}
          </span>
        </div>
        <div
          className={`meter${bytesSeverity ? ` ${bytesSeverity}` : ""}`}
          role="progressbar"
          aria-label={`${scopeLabel} volume storage usage`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={bytesPct}
          aria-valuetext={`${usedGiB} of ${limitGiB} (${bytesPct}%)`}
        >
          <span style={{ width: `${bytesPct}%` }} />
        </div>
        <div className="bench-meter-sub">
          <span>{bytesPct}% used</span>
          <span>Limit: {limitGiB}</span>
        </div>
      </div>

      <div className="bench-meter-item">
        <div className="bench-meter-header">
          <span className="bench-meter-label">Inode Usage</span>
          <span
            className={`bench-meter-value${inodesSeverity ? ` ${inodesSeverity}` : ""}`}
          >
            {usedInodes} / {limitInodes} inodes
          </span>
        </div>
        <div
          className={`meter${inodesSeverity ? ` ${inodesSeverity}` : ""}`}
          role="progressbar"
          aria-label={`${scopeLabel} inode usage`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={inodesPct}
          aria-valuetext={`${usedInodes} of ${limitInodes} inodes (${inodesPct}%)`}
        >
          <span style={{ width: `${inodesPct}%` }} />
        </div>
        <div className="bench-meter-sub">
          <span>{inodesPct}% used</span>
          <span>Limit: {limitInodes}</span>
        </div>
      </div>
    </div>
  );
}

export function Benches({ context }: BenchesProps) {
  const {
    api,
    bench,
    benches: contextBenches,
    activeBenchId,
    navigate,
    selectBench,
    refreshBench,
    notify,
  } = context;

  const [benchesData, setBenchesData] = useState<BenchesResponse | null>(
    contextBenches
  );
  const [loading, setLoading] = useState<boolean>(
    contextBenches === null && bench === null
  );
  const [loadError, setLoadError] = useState<{
    status: number | null;
    message: string;
  } | null>(null);

  // Request sequence & AbortController refs to prevent stale reload overwrites
  const requestSeqRef = useRef<number>(0);
  const activeReloadControllerRef = useRef<AbortController | null>(null);

  // Scoped per-card bench switching state (Set + Maps to avoid prototype/scalar races)
  const [switchingIds, setSwitchingIds] = useState<ReadonlySet<string>>(
    () => new Set()
  );
  const [switchErrors, setSwitchErrors] = useState<Map<string, string>>(
    () => new Map()
  );
  const globalSwitchSeqRef = useRef<number>(0);
  const cardSwitchSeqRef = useRef<Map<string, number>>(new Map());

  // Create invite <dialog> state
  const [createOpen, setCreateOpen] = useState(false);
  const [inviteLabel, setInviteLabel] = useState("");
  const [inviteTtl, setInviteTtl] = useState(86400);
  const [inviteMaxUses, setInviteMaxUses] = useState(1);
  const [creatingInvite, setCreatingInvite] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createdInvite, setCreatedInvite] = useState<InviteRecord | null>(null);
  const [createdCopyFeedback, setCreatedCopyFeedback] = useState<string | null>(
    null
  );
  const [copyFeedbackByInvite, setCopyFeedbackByInvite] = useState<
    Map<string, string>
  >(() => new Map());

  // Revoke invite <dialog> state
  const [revokeTarget, setRevokeTarget] = useState<InviteRecord | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const createDialogRef = useRef<HTMLDialogElement | null>(null);
  const revokeDialogRef = useRef<HTMLDialogElement | null>(null);
  const createLabelInputRef = useRef<HTMLInputElement | null>(null);

  const createTitleId = useId();
  const revokeTitleId = useId();
  const labelFieldId = useId();
  const ttlFieldId = useId();
  const maxUsesFieldId = useId();

  // Keep local state synchronized when parent context delivers updated benches
  useEffect(() => {
    if (contextBenches !== null) {
      requestSeqRef.current += 1;
      activeReloadControllerRef.current?.abort();
      activeReloadControllerRef.current = null;
      setBenchesData(contextBenches);
      setLoadError(null);
      setLoading(false);
    }
  }, [contextBenches]);

  const reloadBenches = useCallback(async () => {
    activeReloadControllerRef.current?.abort();
    const controller = new AbortController();
    activeReloadControllerRef.current = controller;
    const seq = ++requestSeqRef.current;

    setLoading(true);
    setLoadError(null);
    try {
      const next = await api.listMyBenches(controller.signal);
      if (seq !== requestSeqRef.current || controller.signal.aborted) {
        return;
      }
      setBenchesData(next);
      setLoadError(null);
      setLoading(false);
    } catch (err) {
      if (
        isAbortError(err) ||
        controller.signal.aborted ||
        seq !== requestSeqRef.current
      ) {
        return;
      }
      setLoadError(
        toPlainError(
          err,
          "Unable to load your benches and invite links. Wait a moment and try again."
        )
      );
      setLoading(false);
    } finally {
      if (activeReloadControllerRef.current === controller) {
        activeReloadControllerRef.current = null;
      }
    }
  }, [api]);

  // If mounted without preloaded benches, fetch directly from Control API
  useEffect(() => {
    if (contextBenches !== null) return;
    void reloadBenches();
    return () => {
      activeReloadControllerRef.current?.abort();
      activeReloadControllerRef.current = null;
    };
  }, [contextBenches, reloadBenches]);

  // Sync native <dialog> elements cleanly in browsers and jsdom
  useEffect(() => {
    syncDialogOpen(createDialogRef.current, createOpen);
    if (createOpen && !createdInvite) {
      createLabelInputRef.current?.focus();
    }
  }, [createOpen, createdInvite]);

  useEffect(() => {
    syncDialogOpen(revokeDialogRef.current, revokeTarget !== null);
  }, [revokeTarget]);

  const ownedBenches = useMemo<BenchSummary[]>(() => {
    if (benchesData !== null) {
      return benchesData.owned;
    }
    if (bench) {
      return [
        {
          sandbox_id: bench.sandbox_id,
          owner_principal: bench.principal,
          owner_username: bench.username,
          track: bench.track,
          status: bench.status,
          relationship: "owner",
          switch_path: "/_anvil/mine",
          storage: bench.storage,
          toolchains: bench.runtime.toolchains,
        },
      ];
    }
    return [];
  }, [benchesData, bench]);

  const invitedBenches = useMemo<BenchSummary[]>(
    () => benchesData?.invited ?? [],
    [benchesData]
  );

  const activeInvites = useMemo<InviteRecord[]>(
    () => benchesData?.invites ?? [],
    [benchesData]
  );

  const currentActiveId =
    activeBenchId ?? benchesData?.active_sandbox_id ?? bench?.sandbox_id ?? null;

  const guestInvitesEnabled =
    bench?.runtime?.ui?.capabilities?.guest_invites !== false;

  const runtimeLabel = useMemo(() => {
    const ui = bench?.runtime?.ui;
    if (ui?.display_name) {
      return ui.version ? `${ui.display_name} ${ui.version}` : ui.display_name;
    }
    if (bench?.runtime?.adapter) {
      return bench.runtime.version
        ? `${bench.runtime.adapter} ${bench.runtime.version}`
        : bench.runtime.adapter;
    }
    return null;
  }, [bench]);

  const handleSwitchBench = useCallback(
    async (summary: BenchSummary) => {
      const targetId = summary.sandbox_id;
      const globalSeq = ++globalSwitchSeqRef.current;
      const cardSeq = (cardSwitchSeqRef.current.get(targetId) ?? 0) + 1;
      cardSwitchSeqRef.current.set(targetId, cardSeq);

      setSwitchingIds((prev) => {
        const next = new Set(prev);
        next.add(targetId);
        return next;
      });
      setSwitchErrors((prev) => {
        if (!prev.has(targetId)) return prev;
        const next = new Map(prev);
        next.delete(targetId);
        return next;
      });

      try {
        const ok = await selectBench(targetId);
        if (cardSwitchSeqRef.current.get(targetId) !== cardSeq) {
          return;
        }
        if (!ok) {
          setSwitchErrors((prev) => {
            const next = new Map(prev);
            next.set(
              targetId,
              "You do not have permission to switch to this bench, or the switch link is no longer valid."
            );
            return next;
          });
          return;
        }
        if (globalSwitchSeqRef.current === globalSeq) {
          navigate("active");
        }
      } catch (err) {
        if (cardSwitchSeqRef.current.get(targetId) !== cardSeq) {
          return;
        }
        const mapped = toPlainError(
          err,
          "Unable to switch to this bench right now. Check your access and try again."
        );
        setSwitchErrors((prev) => {
          const next = new Map(prev);
          next.set(targetId, mapped.message);
          return next;
        });
      } finally {
        if (cardSwitchSeqRef.current.get(targetId) === cardSeq) {
          setSwitchingIds((prev) => {
            if (!prev.has(targetId)) return prev;
            const next = new Set(prev);
            next.delete(targetId);
            return next;
          });
        }
      }
    },
    [selectBench, navigate]
  );

  const setInviteFeedback = useCallback(
    (inviteId: string | null, message: string) => {
      if (inviteId === null) {
        setCreatedCopyFeedback(message);
        return;
      }
      setCopyFeedbackByInvite((prev) => {
        const next = new Map(prev);
        next.set(inviteId, message);
        return next;
      });
    },
    []
  );

  const copyJoinPath = useCallback(
    async (inviteId: string | null, joinPath: string) => {
      const fullUrl = buildInviteUrl(joinPath);
      if (!fullUrl) {
        setInviteFeedback(
          inviteId,
          "Invite path failed safety validation and was not copied."
        );
        notify("Invite path failed safety validation.", "error");
        return;
      }

      const clipboard =
        typeof navigator !== "undefined" ? navigator.clipboard : undefined;
      if (clipboard && typeof clipboard.writeText === "function") {
        try {
          await clipboard.writeText(fullUrl);
          setInviteFeedback(inviteId, `Copied ${fullUrl}`);
          notify(`Copied invite URL ${fullUrl}.`, "ok");
          return;
        } catch {
          // Fall through to safe manual copy guidance
        }
      }

      setInviteFeedback(
        inviteId,
        "Clipboard access is unavailable in this browser. Select and copy the invite URL manually."
      );
      notify(
        "Clipboard unavailable. Copy the invite URL manually.",
        "warn"
      );
    },
    [notify, setInviteFeedback]
  );

  const openCreateDialog = () => {
    if (!guestInvitesEnabled) return;
    setInviteLabel("");
    setInviteTtl(86400);
    setInviteMaxUses(1);
    setCreateError(null);
    setCreatedInvite(null);
    setCreatedCopyFeedback(null);
    setCreateOpen(true);
  };

  const closeCreateDialog = () => {
    if (creatingInvite) return;
    setCreateOpen(false);
    setCreatedInvite(null);
    setCreateError(null);
    setCreatedCopyFeedback(null);
  };

  const handleCreateInvite = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setCreateError(null);

    const parsedUses = Number.isFinite(inviteMaxUses)
      ? Math.max(1, Math.min(25, Math.floor(inviteMaxUses)))
      : 1;
    const trimmedLabel = inviteLabel.trim();

    setCreatingInvite(true);
    try {
      const created = await api.createInvite({
        label: trimmedLabel || undefined,
        ttl_seconds: inviteTtl,
        max_uses: parsedUses,
      });

      // Advance request sequence so any older in-flight reload cannot clobber this mutation
      requestSeqRef.current += 1;
      if (activeReloadControllerRef.current) {
        activeReloadControllerRef.current.abort();
        activeReloadControllerRef.current = null;
        setLoading(false);
      }

      // Always record the live server-side invite so it stays visible & revocable even if invalid
      setBenchesData((prev) => {
        if (!prev) {
          return {
            active_sandbox_id: currentActiveId ?? undefined,
            owned: ownedBenches,
            invited: [],
            invites: [created],
          };
        }
        const existing = prev.invites.filter(
          (item) => item.invite_id !== created.invite_id
        );
        return {
          ...prev,
          invites: [created, ...existing],
        };
      });
      void Promise.resolve(refreshBench()).catch(() => {});

      if (!isSafeJoinPath(created.join_path)) {
        setCreateError(
          "The server returned an unsafe invite path. The invite has been listed below with Copy disabled so you can revoke it."
        );
        notify("Invite created with an invalid path; revoke it below.", "warn");
        return;
      }

      setCreatedInvite(created);
      setCreatedCopyFeedback(null);
      notify("Invite link created.", "ok");
    } catch (err) {
      const mapped = toPlainError(
        err,
        "Unable to create an invite link right now. Please try again."
      );
      setCreateError(mapped.message);
    } finally {
      setCreatingInvite(false);
    }
  };

  const openRevokeDialog = (invite: InviteRecord) => {
    setRevokeError(null);
    setRevokeTarget(invite);
  };

  const closeRevokeDialog = () => {
    if (revokingId !== null) return;
    setRevokeTarget(null);
    setRevokeError(null);
  };

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) return;
    const targetId = revokeTarget.invite_id;
    setRevokingId(targetId);
    setRevokeError(null);

    try {
      await api.revokeInvite(targetId);
      requestSeqRef.current += 1;
      if (activeReloadControllerRef.current) {
        activeReloadControllerRef.current.abort();
        activeReloadControllerRef.current = null;
        setLoading(false);
      }

      setBenchesData((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          invites: prev.invites.filter((item) => item.invite_id !== targetId),
        };
      });
      setCopyFeedbackByInvite((prev) => {
        if (!prev.has(targetId)) return prev;
        const next = new Map(prev);
        next.delete(targetId);
        return next;
      });
      setRevokeTarget(null);
      notify("Invite link revoked.", "ok");
      void Promise.resolve(refreshBench()).catch(() => {});
    } catch (err) {
      const mapped = toPlainError(
        err,
        "Unable to revoke this invite link. Please try again."
      );
      setRevokeError(mapped.message);
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div className="benches-workspace">
      <div className="ws-head">
        <div>
          <h1>Benches &amp; Invites</h1>
          <p>
            Inspect your persistent 16 GiB volume and toolchains, switch to
            collaborator benches, and manage single-origin invite links.
          </p>
        </div>
        <div className="ws-actions">
          <button
            type="button"
            className="btn"
            onClick={() => void reloadBenches()}
            disabled={loading}
            aria-busy={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={openCreateDialog}
            disabled={!guestInvitesEnabled}
            title={
              guestInvitesEnabled
                ? undefined
                : "Guest invites are disabled by the active runtime adapter."
            }
          >
            Create invite link
          </button>
        </div>
      </div>

      <div className="ws-body">
        {loadError && (
          <section className="bench-error-card" role="alert">
            <div className="card-head">
              <h2>
                {loadError.status === 403
                  ? "Access denied to bench inventory"
                  : loadError.status === 503
                    ? "Bench inventory temporarily unavailable"
                    : "Unable to load benches"}
              </h2>
              <span className="stamp stamp-red">
                {loadError.status ? `HTTP ${loadError.status}` : "Error"}
              </span>
            </div>
            <p>{loadError.message}</p>
            <div className="bench-card-btn-group">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void reloadBenches()}
              >
                Retry
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => navigate("active")}
              >
                Return to Active Bench
              </button>
            </div>
          </section>
        )}

        {!loadError && loading && ownedBenches.length === 0 && (
          <section className="card" aria-live="polite">
            <div className="card-head">
              <h2>Loading bench inventory…</h2>
              <span className="stamp stamp-amber">Loading</span>
            </div>
            <p className="muted">
              Fetching your workspace storage meters, collaborator benches, and
              active invite links.
            </p>
          </section>
        )}

        {/* My Bench (Owned) */}
        {(!loading || ownedBenches.length > 0) && !loadError && (
          <section
            className="benches-section"
            aria-labelledby="benches-owned-heading"
          >
            <div className="benches-section-head">
              <h2 id="benches-owned-heading">My Bench</h2>
              <span className="benches-section-meta">
                {ownedBenches.length} owned
              </span>
            </div>

            {ownedBenches.length === 0 ? (
              <div className="bench-empty-card">
                <h3>No owned bench provisioned yet</h3>
                <p>
                  You do not have an owned workspace bench assigned yet. Open
                  Active Bench to check provisioning status or ask your operator
                  for a bench grant.
                </p>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => navigate("active")}
                >
                  Open Active Bench
                </button>
              </div>
            ) : (
              ownedBenches.map((item) => {
                const isActive = currentActiveId === item.sandbox_id;
                const isSwitching = switchingIds.has(item.sandbox_id);
                const cardError = switchErrors.get(item.sandbox_id);
                const matchesActiveBench =
                  bench !== null && bench.sandbox_id === item.sandbox_id;
                const storage =
                  item.storage ??
                  (matchesActiveBench ? bench.storage : undefined);
                const toolchains =
                  item.toolchains && item.toolchains.length > 0
                    ? item.toolchains
                    : matchesActiveBench
                      ? (bench.runtime?.toolchains ?? [])
                      : [];
                const cardRuntimeLabel = matchesActiveBench
                  ? runtimeLabel
                  : null;

                return (
                  <article
                    key={item.sandbox_id}
                    className={`bench-card${isActive ? " is-active" : ""}`}
                  >
                    <div className="bench-card-top">
                      <div className="bench-card-identity">
                        <div className="bench-card-title-row">
                          <h3 className="bench-card-title">
                            @{item.owner_username}&apos;s Bench
                          </h3>
                          <div className="bench-card-badges">
                            <span className="stamp">Owner</span>
                            <span className={statusStampClass(item.status)}>
                              {item.status}
                            </span>
                            {isActive && (
                              <span className="stamp stamp-cobalt">Active</span>
                            )}
                          </div>
                        </div>
                        <div className="bench-card-meta">
                          <span>{item.sandbox_id}</span>
                          <span>·</span>
                          <span>Track: {item.track}</span>
                          {cardRuntimeLabel && (
                            <>
                              <span>·</span>
                              <span>Runtime: {cardRuntimeLabel}</span>
                            </>
                          )}
                        </div>
                      </div>
                    </div>

                    {storage ? (
                      <StorageMeters
                        storage={storage}
                        scopeLabel={`@${item.owner_username}'s bench`}
                      />
                    ) : (
                      <p className="mono-muted bench-note">
                        Storage telemetry unavailable for this bench.
                      </p>
                    )}

                    <div className="bench-toolchains">
                      <span className="bench-toolchains-label">Toolchains</span>
                      {toolchains.length > 0 ? (
                        <ul
                          className="chip-list bench-chip-list"
                          aria-label="Installed toolchains"
                        >
                          {toolchains.map((tc) => (
                            <li key={tc} className="chip">
                              {tc}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <span className="mono-muted">
                          No toolchain inventory reported yet.
                        </span>
                      )}
                    </div>

                    {cardError && (
                      <div className="inline-alert error" role="alert">
                        {cardError}
                      </div>
                    )}

                    <div className="bench-card-actions">
                      <span className="mono-muted">
                        Persistent volume preserved across restarts and
                        upgrades.
                      </span>
                      <div className="bench-card-btn-group">
                        <button
                          type="button"
                          className="btn"
                          onClick={openCreateDialog}
                          disabled={!guestInvitesEnabled}
                          title={
                            guestInvitesEnabled
                              ? undefined
                              : "Guest invites are disabled by the active runtime adapter."
                          }
                        >
                          Share bench
                        </button>
                        {isActive ? (
                          <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => navigate("active")}
                          >
                            Open Active Bench
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={isSwitching}
                            aria-busy={isSwitching}
                            aria-label={`Switch to @${item.owner_username}'s bench`}
                            onClick={() => void handleSwitchBench(item)}
                          >
                            {isSwitching
                              ? "Switching…"
                              : "Return to my bench"}
                          </button>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })
            )}
          </section>
        )}

        {/* Invited Guest Benches */}
        <section
          className="benches-section"
          aria-labelledby="benches-invited-heading"
        >
          <div className="benches-section-head">
            <h2 id="benches-invited-heading">Shared with me</h2>
            <span className="benches-section-meta">
              {invitedBenches.length} collaborator{" "}
              {invitedBenches.length === 1 ? "bench" : "benches"}
            </span>
          </div>

          {invitedBenches.length === 0 ? (
            <div className="bench-empty-card">
              <h3>No collaborator benches shared yet</h3>
              <p>
                When a teammate shares a single-origin{" "}
                <code className="mono">/_anvil/join/…</code> invite link with
                you, their bench will appear here for 1-click switching.
              </p>
              <button
                type="button"
                className="btn"
                onClick={() => navigate("active")}
              >
                Open Active Bench
              </button>
            </div>
          ) : (
            <div className="invited-benches-grid">
              {invitedBenches.map((item) => {
                const isActive = currentActiveId === item.sandbox_id;
                const isSwitching = switchingIds.has(item.sandbox_id);
                const cardError = switchErrors.get(item.sandbox_id);

                return (
                  <article
                    key={item.sandbox_id}
                    className={`bench-card${isActive ? " is-active" : ""}`}
                  >
                    <div className="bench-card-top">
                      <div className="bench-card-identity">
                        <div className="bench-card-title-row">
                          <h3 className="bench-card-title">
                            @{item.owner_username}&apos;s Bench
                          </h3>
                          <div className="bench-card-badges">
                            <span className="stamp stamp-cobalt">
                              Collaborator
                            </span>
                            <span className={statusStampClass(item.status)}>
                              {item.status}
                            </span>
                            {isActive && (
                              <span className="stamp">Active</span>
                            )}
                          </div>
                        </div>
                        <div className="bench-card-meta">
                          <span>{item.sandbox_id}</span>
                          <span>·</span>
                          <span>Owner: @{item.owner_username}</span>
                        </div>
                      </div>
                    </div>

                    {item.storage ? (
                      <StorageMeters
                        storage={item.storage}
                        scopeLabel={`@${item.owner_username}'s bench`}
                      />
                    ) : (
                      <p className="mono-muted bench-note">
                        Isolated collaborator workspace volume.
                      </p>
                    )}

                    {item.toolchains && item.toolchains.length > 0 && (
                      <div className="bench-toolchains">
                        <span className="bench-toolchains-label">
                          Toolchains
                        </span>
                        <ul
                          className="chip-list bench-chip-list"
                          aria-label={`@${item.owner_username} toolchains`}
                        >
                          {item.toolchains.map((tc) => (
                            <li key={tc} className="chip">
                              {tc}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {cardError && (
                      <div className="inline-alert error" role="alert">
                        {cardError}
                      </div>
                    )}

                    <div className="bench-card-actions">
                      <span className="mono-muted">
                        Guest session banner activates on switch.
                      </span>
                      <div className="bench-card-btn-group">
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={isSwitching}
                          aria-busy={isSwitching}
                          aria-label={`Switch to @${item.owner_username}'s bench`}
                          onClick={() => void handleSwitchBench(item)}
                        >
                          {isSwitching
                            ? "Switching…"
                            : isActive
                              ? "Open bench"
                              : "Switch bench"}
                        </button>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>

        {/* Active Invite Links */}
        <section
          className="benches-section"
          aria-labelledby="benches-invites-heading"
        >
          <div className="benches-section-head">
            <h2 id="benches-invites-heading">Active Invite Links</h2>
            <span className="benches-section-meta">
              {activeInvites.length} active
            </span>
          </div>

          {!guestInvitesEnabled ? (
            <div
              className="bench-empty-card"
              role="status"
              data-testid="guest-invites-disabled-notice"
            >
              <h3>Guest invites disabled by runtime</h3>
              <p>
                The active runtime adapter does not advertise{" "}
                <code className="mono">guest_invites</code> support, so creating
                or managing invite links is unavailable for this bench.
              </p>
            </div>
          ) : activeInvites.length === 0 ? (
            <div className="bench-empty-card">
              <h3>No active invite links</h3>
              <p>
                Create an expiring single-origin invite link to grant a
                collaborator temporary access to your bench without sharing
                credentials.
              </p>
              <button
                type="button"
                className="btn btn-primary"
                onClick={openCreateDialog}
              >
                Create invite link
              </button>
            </div>
          ) : (
            <div className="table-wrap">
              <table className="benches-invites-table">
                <thead>
                  <tr>
                    <th scope="col">Label</th>
                    <th scope="col">Invite URL</th>
                    <th scope="col">Uses</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {activeInvites.map((invite) => {
                    const safe = isSafeJoinPath(invite.join_path);
                    const fullUrl = buildInviteUrl(invite.join_path);
                    const displayLabel =
                      invite.label?.trim() || invite.invite_id;
                    const feedback = copyFeedbackByInvite.get(invite.invite_id);

                    return (
                      <tr key={invite.invite_id}>
                        <td data-label="Label">
                          <strong>{displayLabel}</strong>
                          {invite.label?.trim() && (
                            <div className="mono-muted">{invite.invite_id}</div>
                          )}
                        </td>
                        <td data-label="Invite URL">
                          {safe && fullUrl ? (
                            <code className="invite-path-code">{fullUrl}</code>
                          ) : (
                            <span className="stamp stamp-red">
                              Invalid invite path
                            </span>
                          )}
                          {feedback && (
                            <div
                              className="hint"
                              role="status"
                              aria-live="polite"
                            >
                              {feedback}
                            </div>
                          )}
                        </td>
                        <td data-label="Uses" className="mono tabular">
                          {invite.uses} / {invite.max_uses}
                        </td>
                        <td data-label="Expires" className="mono tabular">
                          {formatTimestamp(invite.expires_at)}
                        </td>
                        <td data-label="Actions">
                          <div className="invite-actions-cell">
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={!safe}
                              aria-label={`Copy invite URL for ${displayLabel}`}
                              onClick={() =>
                                void copyJoinPath(
                                  invite.invite_id,
                                  invite.join_path
                                )
                              }
                            >
                              Copy invite URL
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger-outline"
                              aria-label={`Revoke invite link for ${displayLabel}`}
                              onClick={() => openRevokeDialog(invite)}
                            >
                              Revoke
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Create Invite <dialog> */}
      <dialog
        ref={createDialogRef}
        className="dialog dialog-md"
        aria-labelledby={createTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeCreateDialog();
        }}
      >
        <div className="dialog-shell">
          <div className="dialog-head">
            <h2 id={createTitleId}>Create Invite Link</h2>
            <button
              type="button"
              className="btn btn-sm"
              onClick={closeCreateDialog}
              disabled={creatingInvite}
            >
              Close
            </button>
          </div>

          {createdInvite ? (
            <>
              <div className="dialog-body">
                <div className="inline-alert ok" role="status">
                  Invite link created. Share this single-origin URL with your
                  collaborator.
                </div>

                <div className="invite-path-preview">
                  <span className="bench-toolchains-label">
                    Single-origin invite URL
                  </span>
                  <div className="invite-path-row">
                    <code className="invite-path-code">
                      {buildInviteUrl(createdInvite.join_path) ??
                        createdInvite.join_path}
                    </code>
                    <button
                      type="button"
                      className="btn btn-primary"
                      onClick={() =>
                        void copyJoinPath(null, createdInvite.join_path)
                      }
                    >
                      Copy invite URL
                    </button>
                  </div>
                  {createdCopyFeedback && (
                    <span className="hint" role="status" aria-live="polite">
                      {createdCopyFeedback}
                    </span>
                  )}
                </div>

                <div className="mono-muted tabular">
                  Uses: {createdInvite.uses} / {createdInvite.max_uses} ·
                  Expires: {formatTimestamp(createdInvite.expires_at)}
                </div>
              </div>
              <div className="dialog-foot">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={closeCreateDialog}
                >
                  Done
                </button>
              </div>
            </>
          ) : (
            <form onSubmit={(event) => void handleCreateInvite(event)}>
              <div className="dialog-body">
                <div className="invite-field">
                  <label className="label" htmlFor={labelFieldId}>
                    Label (optional)
                  </label>
                  <input
                    ref={createLabelInputRef}
                    id={labelFieldId}
                    type="text"
                    className="input"
                    value={inviteLabel}
                    onChange={(event) => setInviteLabel(event.target.value)}
                    placeholder="e.g. Pairing session with @bob"
                    maxLength={80}
                    disabled={creatingInvite}
                  />
                  <span className="hint">
                    Helps you identify and revoke active links later.
                  </span>
                </div>

                <div className="invite-form-grid">
                  <div className="invite-field">
                    <label className="label" htmlFor={ttlFieldId}>
                      Expires after
                    </label>
                    <select
                      id={ttlFieldId}
                      className="input"
                      value={inviteTtl}
                      onChange={(event) =>
                        setInviteTtl(Number.parseInt(event.target.value, 10))
                      }
                      disabled={creatingInvite}
                    >
                      {TTL_OPTIONS.map((opt) => (
                        <option key={opt.seconds} value={opt.seconds}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="invite-field">
                    <label className="label" htmlFor={maxUsesFieldId}>
                      Max uses
                    </label>
                    <input
                      id={maxUsesFieldId}
                      type="number"
                      className="input tabular"
                      min={1}
                      max={25}
                      value={inviteMaxUses}
                      onChange={(event) =>
                        setInviteMaxUses(
                          Number.parseInt(event.target.value, 10) || 1
                        )
                      }
                      disabled={creatingInvite}
                    />
                  </div>
                </div>

                {createError && (
                  <div className="inline-alert error" role="alert">
                    {createError}
                  </div>
                )}
              </div>

              <div className="dialog-foot">
                <button
                  type="button"
                  className="btn"
                  onClick={closeCreateDialog}
                  disabled={creatingInvite}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={creatingInvite}
                  aria-busy={creatingInvite}
                >
                  {creatingInvite ? "Creating…" : "Create link"}
                </button>
              </div>
            </form>
          )}
        </div>
      </dialog>

      {/* Revoke Invite Confirmation <dialog> */}
      <dialog
        ref={revokeDialogRef}
        className="dialog dialog-sm"
        aria-labelledby={revokeTitleId}
        onCancel={(event) => {
          event.preventDefault();
          closeRevokeDialog();
        }}
      >
        <div className="dialog-shell">
          <div className="dialog-head">
            <h2 id={revokeTitleId}>Revoke Invite Link</h2>
            <button
              type="button"
              className="btn btn-sm"
              onClick={closeRevokeDialog}
              disabled={revokingId !== null}
            >
              Close
            </button>
          </div>

          <div className="dialog-body">
            {revokeTarget && (
              <>
                <p className="dialog-copy">
                  Revoke invite{" "}
                  <strong>
                    {revokeTarget.label?.trim() || revokeTarget.invite_id}
                  </strong>
                  ? Anyone with this path will no longer be able to join your
                  bench.
                </p>
                {isSafeJoinPath(revokeTarget.join_path) ? (
                  <code className="invite-path-code">
                    {revokeTarget.join_path}
                  </code>
                ) : (
                  <span className="stamp stamp-red">Invalid invite path</span>
                )}
              </>
            )}

            {revokeError && (
              <div className="inline-alert error" role="alert">
                {revokeError}
              </div>
            )}
          </div>

          <div className="dialog-foot">
            <button
              type="button"
              className="btn"
              onClick={closeRevokeDialog}
              disabled={revokingId !== null}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={revokingId !== null}
              aria-busy={revokingId !== null}
              onClick={() => void handleConfirmRevoke()}
            >
              {revokingId !== null ? "Revoking…" : "Revoke invite"}
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}

export default Benches;
