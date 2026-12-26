import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  ApiError,
  type ApprovalDecisionRequest,
  type RouterApprovalRequest,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import "./AdminUsers.css";

export interface AdminApprovalsProps {
  context: WorkspaceSlotContext;
  onPendingCountChange?: (count: number) => void;
}

interface RowFeedback {
  kind: "ok" | "error";
  message: string;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isSessionAuthzFailure(err: ApiError): boolean {
  if (err.status !== 403) {
    return false;
  }
  return !err.code.toLowerCase().startsWith("csrf");
}

function formatTimestamp(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) {
    return iso;
  }
  return new Date(parsed).toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function approvalStampClass(status: string): string {
  const normalized = status.trim().toLowerCase();
  if (normalized === "approved") {
    return "stamp";
  }
  if (normalized === "declined") {
    return "stamp stamp-red";
  }
  return "stamp stamp-amber";
}

function normalizeApproval(
  item: RouterApprovalRequest
): RouterApprovalRequest {
  return {
    ...item,
    requested_models: Array.isArray(item.requested_models)
      ? [...item.requested_models]
      : [],
    approved_models: Array.isArray(item.approved_models)
      ? [...item.approved_models]
      : undefined,
  };
}

export function AdminApprovals({
  context,
  onPendingCountChange,
}: AdminApprovalsProps) {
  const { api, session, navigate, notify } = context;
  const isAdminSession = session?.role === "admin";

  const [approvals, setApprovals] = useState<RouterApprovalRequest[]>([]);
  const [loading, setLoading] = useState<boolean>(isAdminSession);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [accessDenied, setAccessDenied] = useState<boolean>(!isAdminSession);
  const [accessDeniedMessage, setAccessDeniedMessage] = useState<string>(
    "Administrator privileges are required to review router API key approvals."
  );

  const [notes, setNotes] = useState<Record<string, string>>({});
  const [pendingDecisions, setPendingDecisions] = useState<
    Record<string, "approve" | "decline">
  >({});
  const [rowFeedback, setRowFeedback] = useState<Record<string, RowFeedback>>(
    {}
  );
  const [bannerFeedback, setBannerFeedback] = useState<RowFeedback | null>(
    null
  );
  const loadAbortRef = useRef<AbortController | null>(null);
  const idPrefix = useId();

  const clearAllSensitiveState = useCallback(
    (message?: string) => {
      setApprovals([]);
      setNotes({});
      setPendingDecisions({});
      setRowFeedback({});
      setBannerFeedback(null);
      setLoadError(null);
      setLoading(false);
      setAccessDenied(true);
      setAccessDeniedMessage(
        message ??
          "Administrator privileges are required to review router API key approvals."
      );
      onPendingCountChange?.(0);
    },
    [onPendingCountChange]
  );

  const loadApprovals = useCallback(
    async (externalSignal?: AbortSignal) => {
      if (session?.role !== "admin") {
        clearAllSensitiveState();
        return;
      }

      loadAbortRef.current?.abort();
      const controller = new AbortController();
      loadAbortRef.current = controller;

      const onExternalAbort = () => controller.abort();
      if (externalSignal) {
        if (externalSignal.aborted) {
          controller.abort();
          return;
        }
        externalSignal.addEventListener("abort", onExternalAbort, {
          once: true,
        });
      }

      setLoading(true);
      setLoadError(null);

      try {
        const res = await api.listAdminApprovals(controller.signal);
        if (controller.signal.aborted) return;
        const list = Array.isArray(res?.approvals)
          ? res.approvals.map(normalizeApproval)
          : [];
        setAccessDenied(false);
        setApprovals(list);
        setLoading(false);
      } catch (err) {
        if (controller.signal.aborted || isAbortError(err)) return;
        if (err instanceof ApiError && err.status === 403) {
          clearAllSensitiveState(err.userMessage);
          return;
        }
        setLoading(false);
        setLoadError(
          err instanceof ApiError
            ? err.userMessage
            : "Unable to load router approvals from the Control API. Try again."
        );
      } finally {
        externalSignal?.removeEventListener("abort", onExternalAbort);
      }
    },
    [api, session?.role, clearAllSensitiveState]
  );

  useEffect(() => {
    if (!isAdminSession) {
      loadAbortRef.current?.abort();
      clearAllSensitiveState();
      return;
    }

    const controller = new AbortController();
    void loadApprovals(controller.signal);
    return () => {
      controller.abort();
      loadAbortRef.current?.abort();
    };
  }, [isAdminSession, loadApprovals, clearAllSensitiveState]);

  const pendingApprovals = useMemo(
    () =>
      approvals.filter(
        (item) => item.status.trim().toLowerCase() === "pending"
      ),
    [approvals]
  );

  const resolvedApprovals = useMemo(
    () =>
      approvals.filter(
        (item) => item.status.trim().toLowerCase() !== "pending"
      ),
    [approvals]
  );

  useEffect(() => {
    onPendingCountChange?.(pendingApprovals.length);
  }, [pendingApprovals.length, onPendingCountChange]);

  const handleDecision = async (
    approval: RouterApprovalRequest,
    decision: "approve" | "decline"
  ) => {
    const note = (notes[approval.approval_id] ?? "").trim();
    if (note.length > 512 || hasControlChars(note)) {
      setRowFeedback((prev) => ({
        ...prev,
        [approval.approval_id]: {
          kind: "error",
          message:
            "Operator note must be 512 printable characters or fewer.",
        },
      }));
      return;
    }

    const payload: ApprovalDecisionRequest = {
      decision,
    };
    if (note) {
      payload.reason = note;
    }
    if (decision === "approve" && approval.requested_models.length > 0) {
      payload.approved_models = [...approval.requested_models];
    }

    setPendingDecisions((prev) => ({
      ...prev,
      [approval.approval_id]: decision,
    }));
    setRowFeedback((prev) => {
      const next = { ...prev };
      delete next[approval.approval_id];
      return next;
    });

    try {
      const updated = normalizeApproval(
        await api.decideAdminApproval(approval.approval_id, payload)
      );
      setApprovals((prev) =>
        prev.map((item) =>
          item.approval_id === updated.approval_id ? updated : item
        )
      );
      setNotes((prev) => {
        const next = { ...prev };
        delete next[approval.approval_id];
        return next;
      });
      const verb = decision === "approve" ? "Approved" : "Declined";
      const message = `${verb} router request ${updated.approval_id} for @${updated.username}.`;
      setBannerFeedback({ kind: "ok", message });
      notify(message, "ok");
    } catch (err) {
      if (err instanceof ApiError && isSessionAuthzFailure(err)) {
        clearAllSensitiveState(err.userMessage);
        return;
      }
      const message =
        err instanceof ApiError
          ? err.userMessage
          : "Unable to submit approval decision. Try again.";
      setRowFeedback((prev) => ({
        ...prev,
        [approval.approval_id]: { kind: "error", message },
      }));
    } finally {
      setPendingDecisions((prev) => {
        const next = { ...prev };
        delete next[approval.approval_id];
        return next;
      });
    }
  };

  if (accessDenied || !isAdminSession) {
    return (
      <section className="admin-view" aria-label="Router Approvals">
        <div className="ws-head">
          <div>
            <h1>Router Approvals</h1>
            <p>
              Operator review queue for tenant Router API key model requests.
            </p>
          </div>
        </div>
        <div className="ws-body">
          <div className="admin-denied-card" role="alert">
            <div className="admin-denied-head">
              <h2>Access denied</h2>
              <span className="stamp stamp-red">403 Forbidden</span>
            </div>
            <p className="admin-denied-copy">{accessDeniedMessage}</p>
            <div className="admin-denied-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => navigate("active")}
              >
                Return to Active Bench
              </button>
            </div>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="admin-view" aria-label="Router Approvals">
      <div className="ws-head">
        <div>
          <h1>Router Approvals</h1>
          <p>
            Review and decide tenant Router API key model access requests.
            Separate from your personal Capabilities keys.
          </p>
        </div>
        <div className="ws-actions">
          <span className="stamp stamp-amber tabular">
            {pendingApprovals.length} pending
          </span>
          <button
            type="button"
            className="btn"
            onClick={() => void loadApprovals()}
            disabled={loading}
            aria-busy={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>

      <div className="ws-body">
        {bannerFeedback && (
          <div
            className={`inline-alert ${bannerFeedback.kind}`}
            role={bannerFeedback.kind === "error" ? "alert" : "status"}
            aria-live="polite"
          >
            {bannerFeedback.message}
          </div>
        )}

        {loadError && (
          <div className="inline-alert error" role="alert">
            {loadError}
          </div>
        )}

        {loading && approvals.length === 0 ? (
          <div className="card" role="status" aria-live="polite">
            <p className="muted">Loading router approval queue…</p>
          </div>
        ) : pendingApprovals.length === 0 ? (
          <div className="admin-empty-state">
            <h2>No pending router approvals</h2>
            <p>
              All tenant Router API key requests have been reviewed. New
              requests will appear here for operator decision.
            </p>
          </div>
        ) : (
          <div className="approvals-list" aria-label="Pending router approvals">
            {pendingApprovals.map((approval) => {
              const activeDecision = pendingDecisions[approval.approval_id];
              const isBusy = Boolean(activeDecision);
              const feedback = rowFeedback[approval.approval_id];
              const noteInputId = `${idPrefix}-note-${approval.approval_id}`;

              return (
                <article
                  key={approval.approval_id}
                  className="approval-card"
                  aria-label={`Router approval ${approval.approval_id} for @${approval.username}`}
                >
                  <div className="approval-head">
                    <div className="approval-identity">
                      <div className="approval-title-line">
                        <h3>@{approval.username}</h3>
                        <span className="mono-muted tabular">
                          {approval.approval_id}
                        </span>
                      </div>
                      <span className="mono-muted">{approval.principal}</span>
                      <span className="mono-muted tabular">
                        Requested {formatTimestamp(approval.created_at)}
                      </span>
                    </div>
                    <span className={approvalStampClass(approval.status)}>
                      {approval.status}
                    </span>
                  </div>

                  <div className="approval-models-block">
                    <span className="admin-meta-key">Requested models</span>
                    {approval.requested_models.length === 0 ? (
                      <span className="mono-muted">None specified</span>
                    ) : (
                      <div className="chip-list">
                        {approval.requested_models.map((model) => (
                          <span key={model} className="chip">
                            {model}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {approval.reason && (
                    <p className="muted">Requester note: {approval.reason}</p>
                  )}

                  {feedback && (
                    <div
                      className={`inline-alert ${feedback.kind}`}
                      role={feedback.kind === "error" ? "alert" : "status"}
                      aria-live="polite"
                    >
                      {feedback.message}
                    </div>
                  )}

                  <div className="approval-controls">
                    <div className="approval-note-wrap">
                      <label className="label" htmlFor={noteInputId}>
                        Operator note (optional)
                      </label>
                      <input
                        id={noteInputId}
                        type="text"
                        className="input input-sm"
                        maxLength={512}
                        value={notes[approval.approval_id] ?? ""}
                        disabled={isBusy}
                        placeholder="Optional decision note…"
                        aria-label={`Operator note for ${approval.approval_id}`}
                        onChange={(event) =>
                          setNotes((prev) => ({
                            ...prev,
                            [approval.approval_id]: event.target.value,
                          }))
                        }
                      />
                    </div>

                    <div className="approval-buttons">
                      <button
                        type="button"
                        className="btn btn-danger-outline btn-sm"
                        disabled={isBusy}
                        aria-busy={activeDecision === "decline"}
                        aria-label={`Decline router request ${approval.approval_id} for @${approval.username}`}
                        onClick={() => void handleDecision(approval, "decline")}
                      >
                        {activeDecision === "decline"
                          ? "Declining…"
                          : "Decline"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={isBusy}
                        aria-busy={activeDecision === "approve"}
                        aria-label={`Approve router request ${approval.approval_id} for @${approval.username}`}
                        onClick={() => void handleDecision(approval, "approve")}
                      >
                        {activeDecision === "approve"
                          ? "Approving…"
                          : "Approve"}
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}

        {resolvedApprovals.length > 0 && (
          <section className="card" aria-label="Recent approval decisions">
            <div className="card-head">
              <h2>Recent decisions</h2>
              <span className="admin-count">
                {resolvedApprovals.length}{" "}
                {resolvedApprovals.length === 1 ? "decision" : "decisions"}
              </span>
            </div>
            <div className="approvals-list">
              {resolvedApprovals.map((approval) => {
                const normalizedStatus = approval.status.trim().toLowerCase();
                return (
                  <article
                    key={approval.approval_id}
                    className={`approval-card${
                      normalizedStatus === "approved"
                        ? " is-approved"
                        : normalizedStatus === "declined"
                          ? " is-declined"
                          : ""
                    }`}
                  >
                    <div className="approval-head">
                      <div className="approval-identity">
                        <div className="approval-title-line">
                          <h3>@{approval.username}</h3>
                          <span className="mono-muted tabular">
                            {approval.approval_id}
                          </span>
                        </div>
                        <span className="mono-muted tabular">
                          {approval.decided_at
                            ? `Decided ${formatTimestamp(approval.decided_at)}`
                            : `Requested ${formatTimestamp(approval.created_at)}`}
                        </span>
                      </div>
                      <span className={approvalStampClass(approval.status)}>
                        {approval.status}
                      </span>
                    </div>

                    <div className="chip-list">
                      {(approval.approved_models &&
                      approval.approved_models.length > 0
                        ? approval.approved_models
                        : approval.requested_models
                      ).map((model) => (
                        <span key={model} className="chip">
                          {model}
                        </span>
                      ))}
                    </div>

                    {approval.reason && (
                      <p className="muted">Decision note: {approval.reason}</p>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        )}
      </div>
    </section>
  );
}

export default AdminApprovals;
