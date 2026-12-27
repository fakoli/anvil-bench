import { Icon } from "../components/Icon";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnvilApiClient, ApiError, api as defaultApi } from "../api";
import "./SwarmBoard.css";

export interface StatePrdSummary {
  id: string;
  title?: string;
  status?: string;
  revision: number;
  openDecisions: number;
  readyTasks?: number;
  activeClaims?: number;
  totalTasks?: number;
  conflictCount: number;
}

export interface StateTaskItem {
  id: string;
  title: string;
  status: string;
  priority?: string;
  wave: number;
  holder: string | null;
  dependencies: string[];
  conflict: boolean;
  conflictReason?: string;
  conflictFiles: string[];
  worktreePath: string | null;
  branch: string | null;
}

export interface StateStatusCounts {
  ready: number;
  active: number;
  inReview: number;
  done: number;
  blocked: number;
  conflicts: number;
}

export interface StatePanelProps {
  api?: AnvilApiClient;
  benchId?: string | null;
  selectedPrdId?: string | null;
  onSelectPrd?: (prdId: string) => void;
  onFocusWorktree?: (path: string, branch: string) => void;
  onSummaryChange?: (summary: { prdCount: number; conflictCount: number }) => void;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function readString(obj: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      return val.trim();
    }
  }
  return undefined;
}

function readNumber(obj: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "number" && Number.isFinite(val)) {
      return val;
    }
  }
  return undefined;
}

function readStringArray(obj: Record<string, unknown>, ...keys: string[]): string[] {
  for (const key of keys) {
    const val = obj[key];
    if (Array.isArray(val)) {
      return val.filter((item): item is string => typeof item === "string" && item.trim().length > 0);
    }
  }
  return [];
}

function parseStrictFlag(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) && value !== 0;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    return normalized === "true" || normalized === "1";
  }
  return false;
}

function normalizePrds(raw: unknown): StatePrdSummary[] {
  let list: unknown[] = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else {
    const rec = asRecord(raw);
    if (rec && Array.isArray(rec.prds)) {
      list = rec.prds;
    } else if (rec && Array.isArray(rec.items)) {
      list = rec.items;
    }
  }

  const out: StatePrdSummary[] = [];
  for (const item of list) {
    const rec = asRecord(item);
    if (!rec) continue;
    const refRec = asRecord(rec.ref);
    const id =
      readString(rec, "id", "prd_id", "prdId") ??
      (refRec ? readString(refRec, "prd_id", "prdId", "id") : undefined);
    if (!id) continue;

    const decisionsArr = Array.isArray(rec.decisions) ? rec.decisions : [];
    const openDecisionCountFromArr = decisionsArr.filter((d) => {
      const dr = asRecord(d);
      if (!dr) return false;
      const st = readString(dr, "status")?.toLowerCase();
      return st === "open" || st === "pending" || st === "unresolved";
    }).length;

    const openDecisions =
      readNumber(
        rec,
        "open_decisions",
        "openDecisions",
        "open_questions",
        "openQuestions"
      ) ?? openDecisionCountFromArr;

    const conflictsArr = readStringArray(rec, "conflicts", "conflict_tasks");
    const conflictCount =
      readNumber(rec, "conflict_count", "conflictCount") ??
      conflictsArr.length;

    out.push({
      id,
      title: readString(rec, "title", "name"),
      status: readString(rec, "status"),
      revision: Math.max(1, Math.trunc(readNumber(rec, "revision", "rev") ?? 1)),
      openDecisions: Math.max(0, Math.trunc(openDecisions)),
      readyTasks: readNumber(rec, "ready_tasks", "readyTasks"),
      activeClaims: readNumber(rec, "active_claims", "activeClaims"),
      totalTasks: readNumber(rec, "total_tasks", "totalTasks"),
      conflictCount: Math.max(0, Math.trunc(conflictCount)),
    });
  }
  return out;
}

function normalizeTasks(raw: unknown): {
  tasks: StateTaskItem[];
  serverCounts: Partial<StateStatusCounts>;
} {
  let list: unknown[] = [];
  let countsObj: Record<string, unknown> | null = null;

  if (Array.isArray(raw)) {
    list = raw;
  } else {
    const rec = asRecord(raw);
    if (rec) {
      if (Array.isArray(rec.tasks)) {
        list = rec.tasks;
      } else if (Array.isArray(rec.items)) {
        list = rec.items;
      } else if (Array.isArray(rec.waves)) {
        for (const waveEntry of rec.waves) {
          const wr = asRecord(waveEntry);
          if (!wr || !Array.isArray(wr.tasks)) continue;
          const waveNum = readNumber(wr, "wave", "index", "number") ?? 1;
          for (const taskItem of wr.tasks) {
            const tr = asRecord(taskItem);
            if (tr) {
              list.push({ ...tr, wave: tr.wave ?? waveNum });
            }
          }
        }
      }
      countsObj = asRecord(rec.status_counts ?? rec.statusCounts ?? rec.counts);
    }
  }

  const tasks: StateTaskItem[] = [];
  for (const item of list) {
    const rec = asRecord(item);
    if (!rec) continue;
    const refRec = asRecord(rec.ref);
    const id =
      readString(rec, "id", "task_id", "taskId") ??
      (refRec ? readString(refRec, "task_id", "taskId", "id") : undefined);
    if (!id) continue;

    const taskPrdId =
      readString(rec, "prd_id", "prdId") ??
      (refRec ? readString(refRec, "prd_id", "prdId") : undefined);

    const conflictFiles = readStringArray(rec, "conflict_files", "conflictFiles");
    const conflictReason = readString(rec, "conflict_reason", "conflictReason");
    const rawConflict =
      rec.conflict ??
      rec.conflict_flag ??
      rec.conflictFlag ??
      rec.has_conflict ??
      rec.hasConflict;
    const conflict =
      parseStrictFlag(rawConflict) ||
      Boolean(conflictReason) ||
      conflictFiles.length > 0;

    const holder =
      readString(rec, "holder", "claimed_by", "claimedBy", "assignee") ?? null;

    const rawWave = rec.wave ?? rec.wave_index ?? rec.waveIndex;
    const parsedWave =
      typeof rawWave === "number" && Number.isFinite(rawWave)
        ? rawWave
        : typeof rawWave === "string"
          ? Number.parseInt(rawWave.replace(/^wave\s*/i, ""), 10)
          : 1;

    const depSet = new Set<string>(
      readStringArray(rec, "dependencies", "depends_on", "dependsOn")
    );
    const rawDepRefs = rec.dependency_refs ?? rec.dependencyRefs;
    if (Array.isArray(rawDepRefs)) {
      for (const depEntry of rawDepRefs) {
        if (typeof depEntry === "string" && depEntry.trim()) {
          depSet.add(depEntry.trim());
          continue;
        }
        const depRec = asRecord(depEntry);
        if (!depRec) continue;
        const depTaskId = readString(depRec, "task_id", "taskId", "id");
        if (!depTaskId) continue;
        const depPrdId = readString(depRec, "prd_id", "prdId");
        if (depPrdId && taskPrdId && depPrdId !== taskPrdId) {
          depSet.add(`${depPrdId}:${depTaskId}`);
        } else {
          depSet.add(depTaskId);
        }
      }
    }

    tasks.push({
      id,
      title: readString(rec, "title", "summary") ?? id,
      status: (readString(rec, "status") ?? "ready").toLowerCase(),
      priority: readString(rec, "priority"),
      wave: Math.max(1, Number.isFinite(parsedWave) ? Math.trunc(parsedWave) : 1),
      holder,
      dependencies: Array.from(depSet),
      conflict,
      conflictReason,
      conflictFiles,
      worktreePath: readString(rec, "worktree_path", "worktreePath") ?? null,
      branch: readString(rec, "branch") ?? null,
    });
  }

  const serverCounts: Partial<StateStatusCounts> = {};
  if (countsObj) {
    const ready = readNumber(countsObj, "ready", "open", "todo");
    const active = readNumber(countsObj, "active", "in_progress", "claimed");
    const inReview = readNumber(
      countsObj,
      "in_review",
      "inReview",
      "review",
      "needs_review",
      "needsReview"
    );
    const done = readNumber(countsObj, "done", "completed", "merged");
    const blocked = readNumber(countsObj, "blocked", "failed");
    const conflicts = readNumber(countsObj, "conflicts", "conflict");
    if (ready !== undefined) serverCounts.ready = ready;
    if (active !== undefined) serverCounts.active = active;
    if (inReview !== undefined) serverCounts.inReview = inReview;
    if (done !== undefined) serverCounts.done = done;
    if (blocked !== undefined) serverCounts.blocked = blocked;
    if (conflicts !== undefined) serverCounts.conflicts = conflicts;
  }

  return { tasks, serverCounts };
}

function computeStatusCounts(
  tasks: StateTaskItem[],
  serverCounts: Partial<StateStatusCounts>
): StateStatusCounts {
  let ready = 0;
  let active = 0;
  let inReview = 0;
  let done = 0;
  let blocked = 0;
  let conflicts = 0;

  for (const task of tasks) {
    if (task.conflict) conflicts += 1;
    switch (task.status) {
      case "ready":
      case "open":
      case "todo":
        ready += 1;
        break;
      case "in_progress":
      case "claimed":
      case "active":
      case "working":
        active += 1;
        break;
      case "in_review":
      case "needs_review":
      case "review":
      case "submitted":
        inReview += 1;
        break;
      case "done":
      case "completed":
      case "merged":
        done += 1;
        break;
      case "blocked":
      case "failed":
        blocked += 1;
        break;
      default:
        // Ignore unrecognized statuses (e.g. "cancelled", "archived") instead of inflating Ready.
        break;
    }
  }

  return {
    ready: serverCounts.ready ?? ready,
    active: serverCounts.active ?? active,
    inReview: serverCounts.inReview ?? inReview,
    done: serverCounts.done ?? done,
    blocked: serverCounts.blocked ?? blocked,
    conflicts: serverCounts.conflicts ?? conflicts,
  };
}

function taskStatusStamp(status: string): { className: string; label: string } {
  switch (status) {
    case "done":
    case "completed":
    case "merged":
      return { className: "stamp", label: "DONE" };
    case "ready":
    case "open":
    case "todo":
      return { className: "stamp", label: "READY" };
    case "in_progress":
    case "claimed":
    case "active":
    case "working":
      return { className: "stamp stamp-amber", label: "WORKING" };
    case "needs_review":
      return { className: "stamp stamp-cobalt", label: "NEEDS REVIEW" };
    case "in_review":
    case "review":
    case "submitted":
      return { className: "stamp stamp-cobalt", label: "IN REVIEW" };
    case "blocked":
    case "failed":
      return { className: "stamp stamp-red", label: status.toUpperCase() };
    default:
      return { className: "stamp stamp-muted", label: status.toUpperCase() };
  }
}

export function StatePanel({
  api = defaultApi,
  benchId,
  selectedPrdId,
  onSelectPrd,
  onFocusWorktree,
  onSummaryChange,
}: StatePanelProps) {
  const effectiveApi = useMemo(
    () => (benchId ? api.forBench(benchId) : api),
    [api, benchId]
  );
  const [prds, setPrds] = useState<StatePrdSummary[]>([]);
  const [prdsApiClient, setPrdsApiClient] = useState<AnvilApiClient | null>(null);
  const [internalPrdId, setInternalPrdId] = useState<string | null>(
    selectedPrdId ?? null
  );
  const [tasks, setTasks] = useState<StateTaskItem[]>([]);
  const [tasksForPrdId, setTasksForPrdId] = useState<string | null>(null);
  const [serverCounts, setServerCounts] = useState<Partial<StateStatusCounts>>({});

  const [loadingPrds, setLoadingPrds] = useState(true);
  const [loadingTasks, setLoadingTasks] = useState(false);
  const [prdError, setPrdError] = useState<{ status: number; message: string } | null>(null);
  const [taskError, setTaskError] = useState<{ status: number; message: string } | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const activePrdId = selectedPrdId ?? internalPrdId;
  const selectedPrdIdRef = useRef(selectedPrdId);
  selectedPrdIdRef.current = selectedPrdId;

  // Clear stale PRD & task state immediately when effectiveApi (bench) changes so
  // listStateTasks never fires against the new bench with the prior bench's PRD ID.
  useEffect(() => {
    setPrds([]);
    setPrdsApiClient(null);
    setInternalPrdId(selectedPrdIdRef.current ?? null);
    setTasks([]);
    setTasksForPrdId(null);
    setServerCounts({});
    setTaskError(null);
  }, [effectiveApi]);

  const loadPrds = useCallback(
    async (signal?: AbortSignal) => {
      setLoadingPrds(true);
      setPrdError(null);
      try {
        const raw = await effectiveApi.listStatePrds<unknown>(signal);
        if (signal?.aborted) return;
        const normalized = normalizePrds(raw);
        setPrds(normalized);
        setPrdsApiClient(effectiveApi);
        const controlledPrd = selectedPrdIdRef.current;
        setInternalPrdId((prev) => {
          if (controlledPrd && normalized.some((p) => p.id === controlledPrd)) {
            return controlledPrd;
          }
          if (prev && normalized.some((p) => p.id === prev)) {
            return prev;
          }
          return normalized[0]?.id ?? null;
        });
      } catch (err) {
        if (isAbortError(err) || signal?.aborted) return;
        if (err instanceof ApiError) {
          setPrdError({ status: err.status, message: err.userMessage });
        } else {
          setPrdError({
            status: 503,
            message:
              "The anvil-rs state service is temporarily unavailable. Retry in a moment.",
          });
        }
      } finally {
        if (!signal?.aborted) {
          setLoadingPrds(false);
        }
      }
    },
    [effectiveApi]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadPrds(controller.signal);
    return () => controller.abort();
  }, [loadPrds, refreshTick]);

  useEffect(() => {
    if (!activePrdId || prdsApiClient !== effectiveApi) {
      setTasks([]);
      setTasksForPrdId(null);
      setServerCounts({});
      setTaskError(null);
      setLoadingTasks(false);
      return;
    }

    const controller = new AbortController();
    // Clear prior PRD's task list and status counts immediately on switch so
    // stale counts never linger while loading or after a failed switch.
    setTasks([]);
    setTasksForPrdId(null);
    setServerCounts({});
    setLoadingTasks(true);
    setTaskError(null);

    void effectiveApi
      .listStateTasks<unknown>(activePrdId, controller.signal)
      .then((raw) => {
        if (controller.signal.aborted) return;
        const parsed = normalizeTasks(raw);
        setTasks(parsed.tasks);
        setTasksForPrdId(activePrdId);
        setServerCounts(parsed.serverCounts);
      })
      .catch((err) => {
        if (isAbortError(err) || controller.signal.aborted) return;
        setTasks([]);
        setTasksForPrdId(null);
        setServerCounts({});
        if (err instanceof ApiError) {
          setTaskError({ status: err.status, message: err.userMessage });
        } else {
          setTaskError({
            status: 503,
            message:
              "Unable to load task waves from anvil-rs right now. Retry in a moment.",
          });
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingTasks(false);
        }
      });

    return () => controller.abort();
  }, [effectiveApi, prdsApiClient, activePrdId, refreshTick]);

  const activeTasks = useMemo(
    () => (tasksForPrdId === activePrdId && !taskError ? tasks : []),
    [tasks, tasksForPrdId, activePrdId, taskError]
  );

  const activeServerCounts = useMemo(
    () => (tasksForPrdId === activePrdId && !taskError ? serverCounts : {}),
    [serverCounts, tasksForPrdId, activePrdId, taskError]
  );

  const counts = useMemo(
    () => computeStatusCounts(activeTasks, activeServerCounts),
    [activeTasks, activeServerCounts]
  );

  useEffect(() => {
    onSummaryChange?.({
      prdCount: prds.length,
      conflictCount: counts.conflicts,
    });
  }, [prds.length, counts.conflicts, onSummaryChange]);

  const waves = useMemo(() => {
    const byWave = new Map<number, StateTaskItem[]>();
    for (const task of activeTasks) {
      const bucket = byWave.get(task.wave) ?? [];
      bucket.push(task);
      byWave.set(task.wave, bucket);
    }
    return Array.from(byWave.entries()).sort((a, b) => a[0] - b[0]);
  }, [activeTasks]);

  const prdPicker = useRef<HTMLDetailsElement>(null);
  const handleSelectPrd = (prdId: string) => {
    if (prdPicker.current) {
      prdPicker.current.open = false;
      prdPicker.current.querySelector("summary")?.focus();
    }
    setInternalPrdId(prdId);
    onSelectPrd?.(prdId);
  };

  const totalTasks = counts.ready + counts.active + counts.inReview + counts.done + counts.blocked;

  return (
    <section
      className="state-panel"
      aria-label="Anvil State PRDs and task waves"
      data-testid="state-panel"
    >
      <div className="pane-head">
        <h2 className="pane-head-title">PRDs &amp; waves</h2>
        <button
          type="button"
          className="btn btn-sm btn-icon"
          title="Refresh PRDs and task waves"
          disabled={loadingPrds || loadingTasks}
          aria-busy={loadingPrds || loadingTasks}
          aria-label="Refresh PRDs and task waves"
          onClick={() => setRefreshTick((t) => t + 1)}
        >
          <Icon name="refresh" />
        </button>
      </div>

      <div className="pane-scroll">
        {prdError ? (
          <div className="swarm-empty" role="alert" data-testid="state-error">
            <span className="stamp stamp-red">
              {prdError.status === 403 ? "Access Denied" : "State Unavailable"}
            </span>
            <p>{prdError.message}</p>
            {prdError.status !== 403 && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setRefreshTick((t) => t + 1)}
              >
                Retry state sync
              </button>
            )}
          </div>
        ) : loadingPrds && prds.length === 0 ? (
          <div className="inline-alert" role="status" aria-live="polite">
            Loading PRDs and task waves from anvil-rs…
          </div>
        ) : prds.length === 0 ? (
          <div className="swarm-empty" data-testid="state-empty">
            <span className="stamp stamp-muted">No PRDs</span>
            <h3>No PRDs found</h3>
            <p>
              Parse a PRD in this bench with <code>anvil-rs prd parse</code>{" "}
              to track revisions, open decisions, and wave claims here.
            </p>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setRefreshTick((t) => t + 1)}
            >
              Check again
            </button>
          </div>
        ) : (
          <>
            <details className="project-selector" ref={prdPicker}>
              <summary className="wave-head">
                <span>{activePrdId ? "Project · " + activePrdId : "Choose a PRD"}</span>
                <span className="tabular">{prds.length} PRDs</span>
              </summary>
              <div className="prd-list" role="group" aria-label="PRD list">
                {prds.map((prd) => {
                  const isSelected = prd.id === activePrdId;
                  return (
                    <button
                      key={prd.id}
                      type="button"
                      title={prd.title || prd.id}
                      className={`prd-item${isSelected ? " selected" : ""}`}
                      aria-pressed={isSelected}
                      onClick={() => handleSelectPrd(prd.id)}
                    >
                      <div className="prd-item-top">
                        <span className="prd-id">{prd.id}</span>
                        <span className="stamp stamp-muted tabular">
                          rev {prd.revision}
                        </span>
                      </div>
                      {isSelected && prd.title && <span className="prd-title">{prd.title}</span>}
                      <div className="prd-meta">
                        {isSelected && prd.status && <span>{prd.status}</span>}
                        {prd.openDecisions > 0 && (
                          <span className="stamp stamp-amber tabular">
                            {prd.openDecisions} open{" "}
                            {prd.openDecisions === 1 ? "decision" : "decisions"}
                          </span>
                        )}
                        {prd.conflictCount > 0 && (
                          <span className="stamp stamp-red tabular">
                            {prd.conflictCount} conflict
                            {prd.conflictCount === 1 ? "" : "s"}
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>

            </details>
            <strong className="project-name">{prds.find((prd) => prd.id === activePrdId)?.title}</strong>
            {totalTasks > 0 && (
              <progress
                className="task-progress"
                aria-label="Tasks completed"
                max={totalTasks}
                value={counts.done}
              />
            )}
            <div className="state-counts" aria-label="Task status counts">
              <div className="state-count-cell">
                <span className="state-count-label">Ready</span>
                <span className="state-count-value">{counts.ready}</span>
              </div>
              <div className="state-count-cell">
                <span className="state-count-label">Active</span>
                <span className="state-count-value">{counts.active}</span>
              </div>
              <div className="state-count-cell">
                <span className="state-count-label">Review</span>
                <span className="state-count-value">{counts.inReview}</span>
              </div>
              <div className="state-count-cell">
                <span className="state-count-label">Done</span>
                <span className="state-count-value">{counts.done}</span>
              </div>
              {counts.blocked > 0 && (
                <div className="state-count-cell">
                  <span className="state-count-label">Blocked</span>
                  <span className="state-count-value">{counts.blocked}</span>
                </div>
              )}
              {counts.conflicts > 0 && (
                <div className="state-count-cell">
                  <span className="state-count-label">Conflicts</span>
                  <span className="state-count-value">{counts.conflicts}</span>
                </div>
              )}
            </div>

            {taskError ? (
              <div className="inline-alert error" role="alert">
                {taskError.message}
              </div>
            ) : loadingTasks ? (
              <div className="inline-alert" role="status" aria-live="polite">
                Loading task waves…
              </div>
            ) : waves.length === 0 ? (
              <div className="swarm-empty" data-testid="state-tasks-empty">
                <p>No tasks scheduled for {activePrdId} yet.</p>
              </div>
            ) : (
              waves.map(([waveNum, waveTasks]) => (
                <details
                  open={waveNum === waves[0][0]}
                  key={`${activePrdId}-${waveNum}`}
                  className="wave-group"
                  data-testid={`state-wave-${waveNum}`}
                >
                  <summary className="wave-head">
                    <span>Wave {waveNum}</span>
                    <span className="tabular">{waveTasks.length} {waveTasks.length === 1 ? "task" : "tasks"}</span>
                  </summary>
                  <div className="wave-tasks">
                    {waveTasks.map((task) => {
                      const stamp = taskStatusStamp(task.status);
                      return (
                        <article
                          key={task.id}
                          className={`task-row${task.conflict ? " conflict" : ""}`}
                          data-testid={`state-task-${task.id}`}
                        >
                          <div className="task-row-top">
                            <span className="task-id">{task.id}</span>
                            <div className="bot-stamps">
                              {task.conflict && (
                                <span
                                  className="stamp stamp-red"
                                  data-testid={`conflict-flag-${task.id}`}
                                >
                                  CONFLICT
                                </span>
                              )}
                              <span className={stamp.className}>
                                {stamp.label}
                              </span>
                            </div>
                          </div>
                          <span className="task-title">{task.title}</span>
                          <div className="task-meta">
                            {task.holder ? (
                              <span>holder: @{task.holder}</span>
                            ) : null}
                            {task.dependencies.length > 0 && (
                              <span>deps: {task.dependencies.join(", ")}</span>
                            )}
                          </div>
                          {task.conflict && (
                            <div className="task-conflict-note">
                              {task.conflictReason ??
                                (task.conflictFiles.length > 0
                                  ? `Overlapping files: ${task.conflictFiles.join(", ")}`
                                  : "File conflict detected across active claims.")}
                            </div>
                          )}
                          {task.worktreePath && onFocusWorktree && (
                            <div>
                              <button
                                type="button"
                                className="btn btn-sm"
                                aria-label={`Focus worktree for ${task.id}`}
                                onClick={() =>
                                  onFocusWorktree(
                                    task.worktreePath ?? "",
                                    task.branch ?? ""
                                  )
                                }
                              >
                                Focus worktree
                              </button>
                            </div>
                          )}
                        </article>
                      );
                    })}
                  </div>
                </details>
              ))
            )}
          </>
        )}
      </div>
    </section>
  );
}

export default StatePanel;
