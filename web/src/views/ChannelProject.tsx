import { useEffect, useImperativeHandle, useRef, useState, type Ref, type ReactNode } from "react";
import { AnvilApiClient, ApiError } from "../api";
import { DirectoryPicker } from "../components/DirectoryPicker";
import { ChatMarkdown } from "./ChatMarkdown";
import { Icon } from "../components/Icon";
import { ThinkingLevel, DEFAULT_CONTEXT, MAX_CONTEXT, ToolMeter, ToolPicker, type ToolUsage } from "./WorkTools";
import "./ChannelProject.css";

type Task = {
  scope?: { paths: string[]; suite: string };
  testResult?: { command: string; log: string; durationMs: number; passed: boolean };
  reviewBase?: string;
  approvedCommit?: string;
  feedback?: string;
  toolUsage?: ToolUsage[];
  workerContext?: number;
  fileIds?: string[];
  branch?: string;
  diff?: string;
  id: string;
  title: string;
  wave: number;
  status: string;
  role: string;
  instruction: string;
  acceptance: string;
  context: string;
  dependencies: string[];
  agent?: string;
  startedAt?: number;
  finishedAt?: number;
  brief?: string;
  codeResponse?: string;
  changedFiles?: string[];
  score?: { points: number; explanation: string };
  steps?: { instruction: string; brief?: string; result?: string; tokens?: number }[];
  tokens?: number;
  error?: string;
  worktree?: string;
  kind: string;
  result?: string;
  code?: string;
  tests?: string;
  commit?: string;
  expiresAt?: number;
};
type Workbench = { origin: string; label: string } | { pending: true } | { error: string };
function WorkbenchLink({ link }: { link?: Workbench }) {
  if (!link) return null;
  if ("pending" in link) return <span role="status" className="plan-meta">Connecting to Anvil Web…</span>;
  if ("error" in link) return <span role="alert" className="plan-meta">{link.error}</span>;
  return <div className="plan-meta">
    <a className="agent-link" href={link.origin} target="_blank" rel="noopener noreferrer">Open in Anvil ↗</a>
    {" · "}{link.label}
  </div>;
}
type Plan = {
  workbench?: Workbench;
  autoMerge?: boolean;
  workspaceFolder?: string;
  evidence?: { commit: string; ranges: { path: string; first: number; last: number }[] };
  draftPath?: string;
  branch?: string;
  mode?: "isolated" | "shared";
  author?: string;
  questions?: string[];
  decisions?: string[];
  scoring: { autoScore: boolean; autoSplit: boolean; splitAbove: number };
  preparing?: boolean;
  scoringError?: string;
  replacements?: { id: string; title: string; points: number; children: string[] }[];
  source: number;
  title: string;
  markdown: string;
  digest: string;
  revision: number;
  status: string;
  tasks: Task[];
  attempts?: Task[];
  goals: string[];
  summary: string;
  requirements: string[];
};
export type ProjectState = {
  workbench?: Workbench;
  catalog?: string[];
  toolUsage?: Record<string, { context: number; segments: ToolUsage[] }>;
  folders?: { name: string; github?: string }[];
  activeFolder?: string;
  cloning?: string;
  folderError?: string;
  privateGithub?: boolean;
  files?: { id: string; name: string; size: number; type: string }[];
  models: string[];
  directory: string;
  folder?: string;
  parentDirectory?: string;
  coordinatorModel: string;
  projects: Plan[];
  maxParallelism: number;
  availableWorkers?: number;
  limits: {
    specialistAccess?: "brief" | "review";
    parallelism: number;
    workerModel: string;
    thinking?: string;
    instructions?: string;
    contextTokens: number;
    lifetimeMinutes: number;
    idleMinutes: number;
    workTools?: string[];
  };
  drafting?: number;
  draftPreview?: {
    source: number; digest: string;
    plan: Pick<Plan, "title" | "summary" | "goals" | "requirements" | "tasks" | "questions" | "evidence">;
    outline: Pick<Task, "title" | "wave" | "id" | "dependencies">[];
  };
  error?: string;
};
type Props = {
  api: AnvilApiClient;
  channel: string;
  owner: boolean;
  latest?: number;
  lead?: string;
  plans?: { seq: number; body: string; from?: string }[];
  onAgent?: (name: string) => void;
  agentName?: (name: string) => string;
  visible: boolean;
  update?: number;
  onState?: (state: ProjectState) => void;
  onShare: (body: string) => void;
  children?: ReactNode;
  ref: Ref<{ draft: (source: number) => void }>;
};
export function download(name: string, text: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
export function ChannelProject({
  api,
  channel,
  owner,
  latest,
  ref,
  onShare,
  children,
  visible,
  update,
  onState,
  onAgent,
  agentName,
  plans = [],
  lead,
}: Props) {
  const [data, setData] = useState<ProjectState>();
  const [selected, select] = useState<number>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState<"add-folder" | "clone-github">();
  const [bench, setBench] = useState(false);
  const [document, setDocument] = useState<Task | "prd" | "new" | "files" | "scoring" | "settings" | null>(
    null,
  );
  const [preview, setPreview] = useState<{ name: string; type: string; data: string }>();
  const dialog = useRef<HTMLDialogElement>(null);
  const request = useRef(0);
  const project =
    selected === undefined && data?.projects.length === 1
      ? data.projects[0]
      : data?.projects.find((p) => p.source === selected);
  const pendingPlans = plans.filter((plan) => !data?.projects.some((p) => p.source === plan.seq)).reverse();
  const scoring = project?.scoring;
  const scored = project?.tasks.filter((t) => t.score).length ?? 0;
  const needScore = !!scoring && scored !== project?.tasks.length;
  const needSplit =
    project?.tasks.filter((t) => t.status !== "done" && (t.score?.points ?? 0) > (scoring?.splitAbove ?? 5))
      .length ?? 0;
  const proposal = data?.draftPreview;
  const unresolved = !!project?.questions?.length;
  const revisedDraft = project?.status === "draft" && project.revision > 1;
  const pending = project?.tasks.find(t => t.status === "review") ?? project?.tasks.find(t => t.status === "rejected");
  const running = data?.projects.some(
    (p) => p.status === "running" || p.tasks.some((t) => t.status === "working"),
  );
  const refresh = async (body?: object) => {
    const seq = ++request.current;
    if (body) setBusy(true);
    try {
      const result = await api.channelProject<ProjectState>(channel, body);
      if (seq !== request.current) return;
      setData(result);
      onState?.(result);
      setError("");
      if (!result.cloning && (body || (data?.cloning && !result.folderError))) setAdding(undefined);
      if (body && document !== "files") dialog.current?.close();
      return result;
    } catch (err) {
      if (seq === request.current)
        setError(err instanceof ApiError ? err.userMessage : "Couldn’t load this project.");
    } finally {
      if (seq === request.current) setBusy(false);
    }
  };
  useEffect(() => {
    if ((visible || onState) && !busy) void refresh();
  }, [api, channel, visible, update, onState]);
  useEffect(() => {
    return () => {
      request.current++;
    };
  }, [api, channel]);
  useEffect(() => {
    if (busy || !data) return;
    const links = owner && visible ? [data.workbench, project?.workbench] : [];
    const updating = data.cloning || data.drafting || running || data.projects.some(p => p.preparing)
      || links.some(link => link && "pending" in link);
    if (!updating && !links.some(link => link && "error" in link)) return;
    const timer = setTimeout(() => void refresh(), updating ? 1300 : 15000);
    return () => clearTimeout(timer);
  }, [data, busy, running, project, owner, visible]);
  useEffect(() => {
    // A review opened on one draft cannot approve a replacement during polling.
    if (dialog.current?.open) dialog.current.close();
  }, [project?.source, project?.digest, project?.revision]);
  useEffect(() => {
    if (document) dialog.current?.showModal();
  }, [document]);
  const draft = (source: number) => {
    setBench(false);
    select(source);
    if (!data?.projects.some((p) => p.source === source)) void refresh({ action: "draft", source });
  };
  useImperativeHandle(ref, () => ({ draft }));
  const change = (action: string) =>
    project &&
    void refresh({
      action,
      source: project.source,
      digest: project.digest,
      revision: project.revision,
    });
  const complete = project?.tasks.filter((t) => t.status === "done").length ?? 0;
  const waveCount = (tasks: Task[]) => {
    const count = new Set(tasks.map(t => t.wave)).size;
    return count + (count === 1 ? " wave" : " waves");
  };
  const waves = Array.from(new Set(project?.tasks.map((t) => t.wave)));
  const limits = data?.limits;
  const task =
    document && typeof document === "object" ? project?.tasks.find((t) => t.id === document.id) : null;
  const path = data && project ? data.directory + "/plan-" + project.source : "";
  function finishPreview(action: "save-draft" | "discard-draft") {
    if (!proposal) return;
    select(proposal.source);
    void refresh({action, source:proposal.source, digest:proposal.digest});
  }
  const folderBusy = busy || !!data?.cloning || !!data?.drafting || !!proposal;
  const currentFolder = data?.folders?.find(f => f.name === data.activeFolder);
  const planFromRepo = (author: string) =>
    onShare("@" + author + " Review the active repo" + (author === "coordinator" && lead ? " with the PRD Lead" : "") +
      ". Check the implementation and tests, then ask me about open requirements before proposing a PRD with tasks and waves for ");
  return (
    <section className="state-panel channel-project" aria-label="Channel project">
      <div className="pane-head">
        <h2 className="pane-head-title">
          Projects {data && <span className="tab-count">{data.projects.length}</span>}
        </h2>
        <div className="project-actions">
          {!bench && (
            <button
              className="btn btn-sm"
              onClick={() => {
                setPreview(undefined);
                setDocument("files");
              }}
            >
              Files{data?.files?.length ? " " + data.files.length : ""}
            </button>
          )}
          {!bench && owner && (
            <button
              className="btn btn-sm btn-icon"
              title="New project"
              aria-label="New project"
              disabled={folderBusy}
              onClick={() => setDocument("new")}
            >
              +
            </button>
          )}
          {children && (
            <button className="btn btn-sm" onClick={() => setBench(!bench)}>
              {bench ? "Channel" : "Bench"}
            </button>
          )}
          {!bench && owner && limits && (
            <button
              aria-label="Dynamic agent settings"
              title="Dynamic agent settings"
              className="btn btn-sm btn-icon"
              onClick={() => setDocument("settings")}
            >
              <Icon name="gear" />
            </button>
          )}
          {!bench && (
            <button
              aria-label="Refresh projects"
              className="btn btn-sm btn-icon"
              onClick={() => void refresh()}
              disabled={busy}
            >
              <Icon name="refresh" />
            </button>
          )}
        </div>
      </div>
      {bench ? (
        children
      ) : (
        <div className="pane-scroll">
          {(error || data?.error) && (
            <div role="alert" className="inline-alert">
              {error || data?.error}
            </div>
          )}
          {data && <details className="workspace-info channel-folders">
            <summary>Working directory · {data.activeFolder || data.folder || "Channel default"}</summary>
            <code>{data.directory}/{data.activeFolder ? "folders/" + data.activeFolder : "repository"}</code>
            {owner && <WorkbenchLink link={data.workbench} />}
            {owner && !adding && !data.projects.length && !data.files?.length && !data.folders?.length &&
              <DirectoryPicker api={api} value={data.parentDirectory}
                onSelect={parentDirectory => void refresh({ action: "directory", parentDirectory })} disabled={folderBusy} />}
            {!!data.folders?.length && (
              <label>Folder for new PRDs
                <select className="input" disabled={!owner || folderBusy || !!adding} value={data.activeFolder ?? ""}
                  onChange={event => void refresh({ action: "select-folder", name: event.target.value })}>
                  <option value="">Channel default</option>
                  {data.folders.map(folder => <option key={folder.name} value={folder.name}>
                    {folder.name}{folder.github && " · " + folder.github}
                  </option>)}
                </select>
              </label>
            )}
            {currentFolder?.github && <a href={"https://github.com/" + currentFolder.github} target="_blank"
              rel="noreferrer">{currentFolder.github} ↗</a>}
            {owner && currentFolder?.github && !adding &&
              <button className="btn btn-sm" disabled={folderBusy} onClick={() => planFromRepo("coordinator")}>
                Plan from repo
              </button>}
            {owner && !adding && <div className="project-actions">
              <button className="btn btn-sm" disabled={folderBusy} onClick={() => setAdding("add-folder")}>
                <Icon name="folder" />New folder
              </button>
              <button className="btn btn-sm" disabled={folderBusy} onClick={() => setAdding("clone-github")}>
                Clone GitHub repo
              </button>
            </div>}
            {owner && adding && <form key={adding} onSubmit={event => {
              event.preventDefault();
              const fields = new FormData(event.currentTarget);
              const name = String(fields.get("name") ?? "").trim();
              if (!folderBusy) void refresh({
                action: adding, name: name || undefined,
                ...(adding === "clone-github" && { repository: fields.get("repository"), private: fields.has("private") }),
              });
            }}>
              {adding === "clone-github" && <>
                <label>GitHub repository
                  <input className="input" name="repository" required disabled={folderBusy} autoFocus autoComplete="off" maxLength={180}
                    placeholder="owner/repo or https://github.com/owner/repo" />
                </label>
                {data.privateGithub ? <label className="checkbox-row">
                  <input type="checkbox" name="private" disabled={folderBusy} />Private repo · use my GitHub sign-in
                </label> : <span>Public repositories only on this bench.</span>}
              </>}
              <label>Folder name{adding === "clone-github" && " (optional)"}
                <input className="input" name="name" disabled={folderBusy} required={adding === "add-folder"} autoFocus={adding === "add-folder"}
                  maxLength={64} placeholder={adding === "clone-github" ? "Use repository name" : "Folder name"} />
              </label>
              <div className="project-actions">
                <button className="btn btn-sm btn-primary" disabled={folderBusy}>
                  {adding === "clone-github" ? "Clone and use" : "Create and use"}
                </button>
                <button type="button" className="btn btn-sm" disabled={folderBusy} onClick={() => setAdding(undefined)}>Cancel</button>
              </div>
            </form>}
          </details>}
          {data?.cloning && <div role="status" className="inline-alert">Cloning {data.cloning}…</div>}
          {data?.folderError && <div role="alert" className="inline-alert">{data.folderError}</div>}
          {proposal && owner && <section className="draft-comparison" aria-label="Compare draft with chat">
            <div className="plan-meta">From #{proposal.source} · {proposal.plan.tasks.length} tasks · {waveCount(proposal.plan.tasks)}</div>
            <h3 className="plan-title">{proposal.plan.title}</h3>
            <p>{proposal.plan.summary}</p>
            {proposal.plan.evidence && <details>
              <summary>Source excerpts · {proposal.plan.evidence.commit.slice(0,8)}</summary>
              {proposal.plan.evidence.ranges.map((range,index) =>
                <div key={index}><code>{range.path}:{range.first}–{range.last}</code></div>)}
            </details>}
            {!proposal.outline.length && <details open>
              <summary>Original reply · no numbered task outline</summary>
              <ChatMarkdown body={plans.find(p => p.seq === proposal.source)?.body ?? ""} />
            </details>}
            <div className="plan-meta">{proposal.outline.length ? "Task IDs, waves and dependencies retained" : "Proposed tasks"}</div>
            {proposal.plan.tasks.map((item,index) => <details key={item.id}>
              <summary>Wave {item.wave} · {item.id} · {item.title}</summary>
              {proposal.outline[index] && <blockquote><strong>Chat</strong> {proposal.outline[index].title}</blockquote>}
              <p><strong>Draft</strong> {item.instruction}</p>
              <p><strong>Acceptance</strong> {item.acceptance}</p>
              <div className="plan-meta">{item.role} · {item.dependencies.length ? "After " + item.dependencies.join(", ") : "No dependencies"}</div>
              {item.scope && <code>{item.scope.suite} · {item.scope.paths.join(", ")}</code>}
            </details>)}
            {!!proposal.plan.questions?.length && <details>
              <summary>Open questions · {proposal.plan.questions.length}</summary>
              <ol>{proposal.plan.questions.map((question,index) => <li key={index}>{question}</li>)}</ol>
            </details>}
            <div className="project-actions">
              <button className="btn btn-sm" type="button" disabled={busy} onClick={() => finishPreview("discard-draft")}>Discard preview</button>
              <button className="btn btn-sm btn-primary" type="button" disabled={busy} onClick={() => finishPreview("save-draft")}>Save draft</button>
            </div>
          </section>}
          {data?.drafting ? (
            <div role="status" className="inline-alert">
              Drafting a PRD from #{data.drafting}…
            </div>
          ) : !data ? (
            <p>Loading channel…</p>
          ) : !project && data.projects.length ? (
            <div className="project-list">
              {data.projects.map((p) => (
                <button key={p.source} className="project-task" onClick={() => select(p.source)}>
                  <span className="plan-meta">
                    <span className="stamp stamp-cobalt">{p.status}</span> From #{p.source} · Rev {p.revision}
                  </span>
                  <strong>{p.title}</strong>
                  {!!data.folders?.length && <span className="plan-meta">{p.workspaceFolder ?? "Channel default"}</span>}
                  <span className="plan-meta">
                    {p.tasks.filter((t) => t.status === "done").length} / {p.tasks.length} done ·{" "}
                    {waveCount(p.tasks)}
                  </span>
                </button>
              ))}
            </div>
          ) : !project && proposal ? null : !project ? (
            <div className="swarm-empty">
              <h3>No channel PRD yet</h3>
              <p>Choose a coordinator or PRD Lead reply to draft a project.</p>
              {owner && latest && (
                <button className="btn btn-primary" disabled={folderBusy} onClick={() => draft(latest)}>
                  Draft from #{latest}
                </button>
              )}
            </div>
          ) : (
            <>
              <button className="agent-link all-projects" onClick={() => select(0)}>
                ← All projects
              </button>
              <div className="plan-meta">
                <span className="stamp stamp-cobalt">{project.status}</span> From #{project.source} · Rev{" "}
                {project.revision}
              </div>
              <h3 className="plan-title">{project.title}</h3>
              {owner && <WorkbenchLink link={project.workbench} />}
              {project.evidence && <details className="workspace-info">
                <summary>Reviewed {project.evidence.ranges.length} {project.evidence.ranges.length === 1 ? "excerpt" : "excerpts"} · {project.evidence.commit.slice(0, 8)}</summary>
                {project.evidence.ranges.map((range,index) =>
                  <div key={index}><code>{range.path}:{range.first}–{range.last}</code></div>)}
              </details>}
              {!!data.folders?.length && <div className="plan-meta">Project folder · {project.workspaceFolder ?? "Channel default"}</div>}
              {unresolved && (
                <button className="agent-link" onClick={() => setDocument("prd")}>
                  {project.questions!.length} open{" "}
                  {project.questions!.length === 1 ? "question" : "questions"} · Review
                </button>
              )}
              <div className="project-actions">
                <button className="btn btn-sm" onClick={() => setDocument("prd")}>
                  <Icon name="project" />
                  {owner && project.status === "draft"
                    ? revisedDraft
                      ? "Review revision " + project.revision
                      : "Review PRD"
                    : "Read PRD"}
                </button>
                {owner && scoring && (
                  <button
                    className="btn btn-sm"
                    disabled={busy || project.preparing}
                    onClick={() => setDocument("scoring")}
                  >
                    <Icon name="gear" />
                    Scoring
                  </button>
                )}
                {pending && !running && (
                <button className="btn btn-sm btn-primary" onClick={() => setDocument(pending)}>
                  {pending.status === "review" ? "Review changes" : "Review rejection"} · {pending.id}
                </button>
              )}
              {owner && project.status === "running" && (
                  <button className="btn btn-sm" disabled={busy} onClick={() => change("pause")}>
                    <Icon name="pause" />
                    Pause
                  </button>
                )}
                {owner &&
                  !pending && ["approved", "paused"].includes(project.status) &&
                  !project.preparing &&
                  (needScore ? (
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={busy || running}
                      onClick={() => change("score")}
                    >
                      Score tasks
                    </button>
                  ) : needSplit ? (
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={busy || running}
                      onClick={() => change("split")}
                    >
                      Split {needSplit} {needSplit === 1 ? "task" : "tasks"}
                    </button>
                  ) : (
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={busy || running || data?.availableWorkers === 0}
                      onClick={() => change("start")}
                    >
                      <Icon name="play" />
                      {project.status === "approved" ? "Start" : "Resume"}
                    </button>
                  ))}
              </div>
              {owner && !running && project.status !== "complete" && data?.availableWorkers === 0 && (
                <div className="plan-meta" role="status">
                  All agent slots are in use. Archive an unused agent in Members to free a worker slot.
                </div>
              )}
              {revisedDraft && (
                <div className="plan-meta" role="status">
                  This revision needs owner approval before Start.
                </div>
              )}
              {project.scoringError && (
                <div className="inline-alert" role="alert">
                  {project.scoringError}
                </div>
              )}
              {scoring && (
                <div className="plan-meta" role="status">
                  {project.preparing
                    ? "Coordinator is drafting replacement tasks…"
                    : project.status === "draft"
                      ? (scoring.autoScore ? "Auto-score on approval" : "Manual scoring") +
                        " · " +
                        (scoring.autoSplit ? "Auto-split" : "Split manually") +
                        " above " +
                        scoring.splitAbove +
                        " points"
                      : scored +
                        " / " +
                        project.tasks.length +
                        " scored" +
                        (needSplit ? " · " + needSplit + (needSplit === 1 ? " needs splitting" : " need splitting") : "")}
                </div>
              )}
              <div className="project-progress">
                <b>
                  {complete} / {project.tasks.length} done
                </b>
                <span>
                  {waveCount(project.tasks)} · {project.mode === "shared" ? 1 : limits?.parallelism} at once
                </span>
              </div>
              <progress aria-label="Project completion" max={project.tasks.length} value={complete} />
              {waves.map((wave) => {
                const tasks = project.tasks.filter((t) => t.wave === wave);
                return (
                  <details
                    key={project.source + "-" + wave}
                    className="wave-group"
                    open={wave === 1 || tasks.some((t) => ["failed", "working", "review", "rejected"].includes(t.status))}
                  >
                    <summary className="wave-head">
                      <span>Wave {wave}</span>
                      <span>
                        {tasks.length} {tasks.length === 1 ? "task" : "tasks"}
                      </span>
                    </summary>
                    {tasks.map((t) => (
                      <div key={t.id} className="task-row">
                        <button className="project-task" onClick={() => setDocument(t)}>
                          <span className="plan-meta">
                            {t.id}
                            {(!t.agent || agentName?.(t.agent) !== t.role) && " · " + t.role}{" "}
                            <span className={"task-state " + t.status}>{t.status}</span>
                          </span>
                          <strong>{t.title}</strong>
                          <span className="plan-meta">
                            {t.score && (
                              <span title="Fibonacci estimate">
                                {t.score.points} pts
                                {t.steps?.length ? " · " + t.steps.length + " steps" : ""} ·{" "}
                              </span>
                            )}
                            {t.context === "project" ? "Project context" : "Task context"}
                            {t.dependencies.length ? " · After " + t.dependencies.join(", ") : ""}
                          </span>
                          {t.error && <span className="task-state failed">{t.error}</span>}
                        </button>
                        {t.agent && (
                          <button
                            type="button"
                            className="agent-link task-agent"
                            onClick={() => onAgent?.(t.agent!)}
                          >
                            <Icon name="transcript" /> {agentName?.(t.agent) ?? "@" + t.agent}
                          </button>
                        )}
                      </div>
                    ))}
                  </details>
                );
              })}
              <details className="workspace-info">
                <summary>Shared workspace</summary>
                <code>{path}/</code>
                {project.branch && (
                  <>
                    <code>{project.branch}</code>
                    <label>
                      Worker workspace
                      <select
                        className="input"
                        disabled={
                          !owner ||
                          busy ||
                          project.preparing ||
                          !["approved", "draft"].includes(project.status)
                        }
                        value={project.mode}
                        onChange={(event) =>
                          void refresh({
                            action: "mode",
                            source: project.source,
                            digest: project.digest,
                            mode: event.target.value,
                          })
                        }
                      >
                        <option value="isolated">Isolated branches</option>
                        <option value="shared" disabled={project.tasks.some(t => t.scope)}>Shared branch · one at a time</option>
                      </select>
                    </label>
                  </>
                )}
                <label>Local merge
                  <select className="input" value={project.autoMerge ? "auto" : "manual"}
                    disabled={!owner || busy || project.preparing || !["draft", "approved"].includes(project.status)}
                    onChange={event => void refresh({
                      action: "merge-policy", source: project.source, digest: project.digest,
                      revision: project.revision, autoMerge: event.target.value === "auto",
                    })}>
                    <option value="manual">Owner review before merge</option>
                    <option value="auto">Auto-merge after checks</option>
                  </select>
                </label>
                <p>
                  {project.mode === "shared"
                    ? "Workers take turns on the project branch."
                    : "Each task runs in a separate Git worktree."}{" "}
                  Changes stay local.
                </p>
                {project.tasks.map(
                  (t) =>
                    t.status === "done" && (
                      <button className="btn btn-sm" key={t.id} onClick={() => setDocument(t)}>
                        {t.id} · {t.title}
                      </button>
                    ),
                )}
              </details>
            </>
          )}
        </div>
      )}
      <dialog
        ref={dialog}
        className="dialog dialog-md"
        onClose={() => { setDocument(null); setError(""); }}
        aria-label={
          task?.title ??
          (document === "files"
            ? "Channel files"
            : document === "new"
              ? "New project"
              : document === "scoring"
                ? "Project scoring"
                : document === "settings"
                  ? "Dynamic agent settings"
                  : "Review PRD")
        }
      >
        {document === "files" ? (
          <div className="dialog-shell">
            <div className="dialog-head">
              <h2>Channel files</h2>
              <button className="btn" onClick={() => dialog.current?.close()}>
                Close
              </button>
            </div>
            <div className="dialog-body project-document">
              {owner && (
                <label className="project-upload">
                  Upload to #{channel}
                  <input
                    type="file"
                    accept=".png,.jpeg,.jpg,.txt,.md"
                    disabled={busy}
                    onChange={(e) => {
                      const file = e.currentTarget.files?.[0];
                      e.currentTarget.value = "";
                      if (!file) return;
                      if (file.size > 320 * 1024) {
                        setError("Use an image up to 320 KiB or text up to 4 KiB.");
                        return;
                      }
                      const reader = new FileReader();
                      reader.onload = () =>
                        void refresh({
                          action: "upload",
                          name: file.name,
                          data: String(reader.result).split(",")[1],
                        });
                      reader.onerror = () => setError("Couldn’t read this file.");
                      reader.readAsDataURL(file);
                    }}
                  />
                  <span className="hint">
                    PNG or JPEG up to 320 KiB and 4096 px per side · TXT or Markdown up to 4 KiB. Everyone in this channel can read
                    uploads.
                  </span>
                </label>
              )}
              {error && <p role="alert">{error}</p>}
              {!data?.files?.length && <p>No files shared yet.</p>}
              {data?.files?.map((file) => (
                <div key={file.id} className="channel-file">
                  <button
                    className="agent-link"
                    onClick={() =>
                      void api
                        .channelFile(channel, file.id)
                        .then(setPreview)
                        .catch(() => setError("Couldn’t open that file."))
                    }
                  >
                    {file.name}
                  </button>
                  <button
                    className="btn btn-sm"
                    onClick={() => {
                      dialog.current?.close();
                      onShare("[file:" + file.id + "]");
                    }}
                  >
                    Add to chat
                  </button>
                </div>
              ))}
              {preview &&
                (preview.type.startsWith("image/") ? (
                  <img
                    className="file-preview"
                    alt={preview.name}
                    src={"data:" + preview.type + ";base64," + preview.data}
                  />
                ) : (
                  <pre>
                    {new TextDecoder().decode(Uint8Array.from(atob(preview.data), (c) => c.charCodeAt(0)))}
                  </pre>
                ))}
            </div>
          </div>
        ) : document === "new" ? (
          <div className="dialog-shell">
            <div className="dialog-head">
              <h2>New project</h2>
              <button className="btn btn-icon" aria-label="Close" onClick={() => dialog.current?.close()}>
                <Icon name="close" />
              </button>
            </div>
            <div className="dialog-body">
              {pendingPlans.length ? (
                <>
                  <strong>Draft from a reply</strong>
                  {pendingPlans.map((p) => (
                    <button className="project-task" key={p.seq} disabled={folderBusy} onClick={() => draft(p.seq)}>
                      #{p.seq} {p.from && "@" + p.from} · {p.body.replaceAll("**", "").slice(0, 140)}
                    </button>
                  ))}
                </>
              ) : (
                <p>Ask for a plan, then select PRD on the reply.</p>
              )}
              {error && <p role="alert">{error}</p>}
            </div>
            <div className="dialog-foot">
              {lead && (
                <button
                  className="btn btn-primary"
                  onClick={() => {
                    dialog.current?.close();
                    if (currentFolder?.github) planFromRepo(lead);
                    else onShare("@" + lead + " Help me write a PRD. Ask me about the requirements for ");
                  }}
                >
                  Ask PRD Lead
                </button>
              )}
              <button
                className="btn"
                onClick={() => {
                  dialog.current?.close();
                  if (currentFolder?.github) planFromRepo("coordinator");
                  else onShare("@coordinator Prepare a project plan for ");
                }}
              >
                Ask coordinator
              </button>
            </div>
          </div>
        ) : document === "scoring" && project && scoring ? (
          <form
            className="dialog-shell"
            onSubmit={(event) => {
              event.preventDefault();
              const fields = new FormData(event.currentTarget);
              void refresh({
                action: "scoring",
                source: project.source,
                digest: project.digest,
                autoScore: fields.has("autoScore"),
                autoSplit: fields.has("autoSplit"),
                splitAbove: Number(fields.get("threshold")),
              });
            }}
          >
            <div className="dialog-head">
              <h2>Project scoring</h2>
            </div>
            <div className="dialog-body project-form">
              <strong>{project.title}</strong>
              <label className="score-toggle">
                <input
                  disabled={!["draft", "approved"].includes(project.status)}
                  type="checkbox"
                  name="autoScore"
                  defaultChecked={scoring.autoScore}
                />{" "}
                Auto-score after approval
              </label>
              <label className="score-toggle">
                <input
                  disabled={!["draft", "approved"].includes(project.status)}
                  type="checkbox"
                  name="autoSplit"
                  defaultChecked={scoring.autoSplit}
                />{" "}
                Auto-split complex tasks
              </label>
              <label>
                Split above
                <select
                  disabled={!["draft", "approved"].includes(project.status)}
                  name="threshold"
                  className="input"
                  defaultValue={scoring.splitAbove}
                >
                  {[3, 5, 8].map((n) => (
                    <option key={n} value={n}>
                      {n} points
                    </option>
                  ))}
                </select>
              </label>
              <span className="hint">
                Fibonacci estimates use 2, 3, 5, 8 or 13 points. Tasks at the threshold pass.
              </span>
              <span className="hint">
                {["draft", "approved"].includes(project.status)
                  ? "Splits create a new PRD revision for your approval. Workers wait until you click Start."
                  : "Scoring settings are locked after Start."}
              </span>
              {error && <p role="alert">{error}</p>}
            </div>
            <div className="dialog-foot">
              <button type="button" className="btn" onClick={() => dialog.current?.close()}>
                Close
              </button>
              {["draft", "approved"].includes(project.status) && (
                <button className="btn btn-primary" disabled={busy}>
                  Save settings
                </button>
              )}
            </div>
          </form>
        ) : document === "settings" && limits && data ? (
          <form
            className="dialog-shell"
            onSubmit={(event) => {
              event.preventDefault();
              const fields = new FormData(event.currentTarget);
              void refresh({
                action: "settings",
                workerModel: fields.get("model"),
                specialistAccess: fields.get("specialistAccess"),
                thinking: fields.get("thinking"),
                instructions: fields.get("instructions"),
                parallelism: Number(fields.get("parallelism")),
                contextTokens: Number(fields.get("context")),
                lifetimeMinutes: Number(fields.get("minutes")),
                idleMinutes: Number(fields.get("idle")),
                ...(fields.has("toolCatalog") && { workTools: fields.getAll("workTools").map(String) }),
              });
            }}
          >
            <div className="dialog-head">
              <h2>Dynamic agents</h2>
            </div>
            <div className="dialog-body project-form">
              <span>Coordinator · {data.coordinatorModel}</span>
              <label>
                Worker model
                <select className="input" name="model" defaultValue={limits.workerModel}>
                  {data.models.map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                </select>
              </label>
              <ThinkingLevel value={limits.thinking} />
              <label>
                Specialist access
                <select className="input" name="specialistAccess" defaultValue={limits.specialistAccess ?? "review"}>
                  <option value="review">Read-only on owner request</option>
                  <option value="brief">Brief only</option>
                </select>
              </label>
              <label>
                Parallel tasks
                <input
                  className="input"
                  type="number"
                  name="parallelism"
                  required
                  min={1}
                  max={data.maxParallelism}
                  defaultValue={limits.parallelism}
                />
              </label>
              <label>
                Context ceiling (tokens)
                <input
                  className="input"
                  type="number"
                  name="context"
                  required
                  min={2048}
                  max={MAX_CONTEXT}
                  defaultValue={limits.contextTokens}
                />
              </label>
              <label>
                Maximum lifetime (minutes)
                <input
                  className="input"
                  type="number"
                  name="minutes"
                  required
                  min={1}
                  max={1440}
                  defaultValue={limits.lifetimeMinutes}
                />
              </label>
              <label>
                Archive after idle (minutes)
                <input
                  className="input"
                  type="number"
                  name="idle"
                  required
                  min={1}
                  max={60}
                  defaultValue={limits.idleMinutes ?? 5}
                />
              </label>
              <span className="hint">
                Workers can take another task in this project. A new assignment or chat reply resets the idle
                timer. Maximum lifetime still applies.
              </span>
              <ToolPicker workers preferences={limits} catalog={data.catalog} selected={limits.workTools} context={limits.contextTokens} />
              {running && <span>Pause and let current tasks finish to edit settings.</span>}
              {error && <span role="alert">{error}</span>}
            </div>
            <div className="dialog-foot">
              <button type="button" className="btn" onClick={() => dialog.current?.close()}>
                Cancel
              </button>
              <button className="btn btn-primary" disabled={busy || running}>
                Save settings
              </button>
            </div>
          </form>
        ) : (
          project &&
          document && (
            <div className="dialog-shell">
              <div className="dialog-head">
                <h2>{task?.title ?? project.title}</h2>
                <button className="btn btn-icon" aria-label="Close" onClick={() => dialog.current?.close()}>
                  <Icon name="close" />
                </button>
              </div>
              <div className="dialog-body project-document">
                {task ? (
                  <>
                    <strong>
                      {task.id} · {task.role} · Wave {task.wave}
                    </strong>
                    {task.branch && <code>{task.branch}</code>}
                    {task.commit && <code>Commit {task.commit.slice(0,12)}{task.reviewBase && " → " + task.reviewBase.slice(0,12)}</code>}
                    {task.scope && <span>Editable · {task.scope.paths.join(", ")} · {task.scope.suite}</span>}
                    {task.testResult && (
                      <details open={!task.testResult.passed}>
                        <summary>{task.testResult.passed ? "Passed" : "Failed"} · {task.testResult.command} · {task.testResult.durationMs} ms</summary>
                        <pre>{task.testResult.log}</pre>
                      </details>
                    )}
                    <ToolMeter usage={task.toolUsage} context={task.workerContext ?? limits?.contextTokens ?? DEFAULT_CONTEXT} />
                    {task.feedback && <p>{task.feedback}</p>}
                    {!!task.diff && (task.status !== "review" || task.reviewBase) && (
                      <details open={task.status === "review"}>
                        <summary>Review changes</summary>
                        <pre className="review-diff">{task.diff.split("\n").map((line, i) =>
                          <span key={i} className={line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : ""}>{line}{"\n"}</span>)}</pre>
                      </details>
                    )}
                    {task.status === "review" && !task.reviewBase && (
                      <button type="button" className="btn" disabled={busy} onClick={async () => {
                        const latest = await refresh();
                        const updated = latest?.projects.find(p => p.source === project.source)?.tasks.find(t => t.id === task.id);
                        if (updated) setDocument(current => current === document ? updated : current);
                      }}>Refresh diff</button>
                    )}
                    {owner && typeof document === "object" && !running && ["review", "rejected"].includes(task.status) && (
                      task.commit !== document.commit || task.reviewBase !== document.reviewBase ?
                      <span role="alert">This change was updated. Reopen the task to review it.</span> :
                      <form className="revision-changes" key={task.commit} noValidate onSubmit={event => {
                        event.preventDefault();
                        const decision = (event.nativeEvent as SubmitEvent).submitter?.getAttribute("value");
                        if (!decision || (decision === "changes" && !event.currentTarget.reportValidity())) return;
                        void refresh({
                          action: "review-task", source: project.source, task: task.id,
                          digest: project.digest, revision: project.revision, commit: document.commit,
                          base: document.reviewBase, decision, ...(decision === "changes" && { feedback: new FormData(event.currentTarget).get("feedback") }),
                        });
                      }}>
                        {!task.approvedCommit && <label>Revision notes
                          <textarea className="input" name="feedback" rows={2} maxLength={1200} required
                            placeholder="What should the worker change?" />
                        </label>}
                        <div className="review-actions">
                          {task.status === "review" && <>
                            <button className="btn btn-primary" value="merge" disabled={busy || !task.reviewBase || !task.diff}>{task.approvedCommit ? "Retry local merge" : "Approve & merge"}</button>
                            {!task.approvedCommit && <button className="btn" value="reject" disabled={busy}>Reject</button>}
                          </>}
                          {!task.approvedCommit && <button className="btn" value="changes" disabled={busy}>Request changes</button>}
                        </div>
                      </form>
                    )}
                    {task.fileIds?.map((id) => (
                      <span className="hint" key={id}>
                        Input · {data?.files?.find((f) => f.id === id)?.name ?? id}
                      </span>
                    ))}
                    {owner && project.status === "draft" && task.status === "proposed" ? (
                      <form className="revision-changes" onSubmit={event => {
                        event.preventDefault();
                        const fields = new FormData(event.currentTarget);
                        void refresh({
                          ...(fields.has("paths") && (task.scope || String(fields.get("paths")).trim()) && {
                            paths: String(fields.get("paths")).split(/\r?\n/).map(p => p.trim()).filter(Boolean),
                            suite: fields.get("suite"),
                          }),
                          action: "edit-task", source: project.source, task: task.id,
                          digest: project.digest, revision: project.revision,
                          instruction: fields.get("instruction"), acceptance: fields.get("acceptance"),
                        });
                      }}>
                        <label>Task instructions
                          <textarea className="input" name="instruction" required rows={7} maxLength={2400}
                            defaultValue={task.instruction} />
                        </label>
                        <label>Acceptance criteria
                          <textarea className="input" name="acceptance" required rows={3} maxLength={420}
                            defaultValue={task.acceptance} />
                        </label>
                        {project.branch && project.mode !== "shared" && (
                          <details open={!!task.scope}>
                            <summary>Repository edits</summary>
                            <label>Editable files · up to 7, one relative path per line
                              <textarea className="input" name="paths" rows={3} placeholder="src/example.js"
                                defaultValue={task.scope?.paths.join("\n")} />
                            </label>
                            <label>Offline test suite
                              <select className="input" name="suite" defaultValue={task.scope?.suite ?? "node"}>
                                <option value="node">node --test</option>
                                <option value="npm">npm test</option>
                                <option value="python">python3 -m unittest discover</option>
                                <option value="go">go test ./...</option>
                                <option value="cargo">cargo test --locked --offline</option>
                              </select>
                            </label>
                            {task.scope && <small>Clear the paths to switch to a written deliverable.</small>}
                          </details>
                        )}
                        <button type="submit" className="btn btn-primary" disabled={busy}>Save new revision</button>
                      </form>
                    ) : (
                      <>
                        <p>{task.instruction}</p>
                        <strong>Acceptance</strong>
                        <p>{task.acceptance}</p>
                      </>
                    )}
                    {task.score && (
                      <details>
                        <summary>{task.score.points} points · Anvil scoring details</summary>
                        <p>{task.score.explanation}</p>
                      </details>
                    )}
                    {task.steps && (
                      <>
                        <strong>Execution steps</strong>
                        <ol>
                          {task.steps.map((step, i) => (
                            <li key={i}>
                              {step.result ? "✓ " : ""}
                              {step.instruction}
                            </li>
                          ))}
                        </ol>
                      </>
                    )}
                    <strong>Worker brief</strong>
                    <p>
                      {task.context === "project"
                        ? "Full PRD and bounded previous results"
                        : "Task instructions, constraints and direct dependency results"}{" "}
                      · {task.kind}
                    </p>
                    {task.agent && (
                      <p>
                        <button
                          type="button"
                          className="agent-link"
                          onClick={() => {
                            dialog.current?.close();
                            onAgent?.(task.agent!);
                          }}
                        >
                          {agentName?.(task.agent) ?? "@" + task.agent}
                        </button>{" "}
                        · {task.status} · {task.tokens ?? 0} tokens
                      </p>
                    )}
                    {task.changedFiles?.map((path) => (
                      <code key={path}>{path}</code>
                    ))}
                    {task.worktree && (
                      <code>
                        {task.worktree} {task.commit?.slice(0, 8)}
                      </code>
                    )}
                    {task.error && <span role="alert">{task.error}</span>}
                    {task.error && task.codeResponse && (
                      <details>
                        <summary>Worker response</summary>
                        <pre>{task.codeResponse}</pre>
                      </details>
                    )}
                    {task.result && (
                      <>
                        <strong>Deliverable</strong>
                        <p>{task.result}</p>
                      </>
                    )}
                    {task.code && (
                      <>
                        <strong>Code</strong>
                        <pre>{task.code}</pre>
                        <strong>Tests</strong>
                        <pre>{task.tests}</pre>
                      </>
                    )}
                  </>
                ) : (
                  <>
                    <span>
                      PRD · Revision {project.revision} · {project.status}{" "}
                      {project.author && " · @" + project.author}
                    </span>
                    {unresolved && (
                      <form
                        id="prd-questions"
                        className="revision-changes"
                        onSubmit={(event) => {
                          event.preventDefault();
                          if (!owner || busy) return;
                          const answers = new FormData(event.currentTarget).getAll("answer");
                          void refresh({
                            action: "answer",
                            answers,
                            source: project.source,
                            digest: project.digest,
                            revision: project.revision,
                          });
                        }}
                      >
                        <strong>Open questions</strong>
                        {project.questions!.map((question, i) => (
                          <label key={i}>
                            {question}
                            {owner && (
                              <textarea className="input" maxLength={320} name="answer" required rows={2} />
                            )}
                          </label>
                        ))}
                      </form>
                    )}
                    {!!project.decisions?.length && (
                      <div className="revision-changes">
                        <strong>Owner decisions</strong>
                        {project.decisions.map((answer, i) => (
                          <p key={i}>{answer}</p>
                        ))}
                      </div>
                    )}
                    {project.replacements?.length ? (
                      <div className="revision-changes">
                        <strong>Changes from revision {project.revision - 1}</strong>
                        {project.replacements.map(({ id, title, points, children }) => (
                          <div key={id}>
                            <p>
                              {id} · {title} · {points} points
                            </p>
                            <p>Replaced by {children.join(", ")}</p>
                          </div>
                        ))}
                      </div>
                    ) : null}
                    <p>{project.summary}</p>
                    <strong>Goals</strong>
                    <ul>
                      {project.goals.map((g, i) => (
                        <li key={i}>{g}</li>
                      ))}
                    </ul>
                    <strong>Requirements</strong>
                    <ol>
                      {project.requirements.map((g, i) => (
                        <li key={i}>{g}</li>
                      ))}
                    </ol>
                    {project.tasks.map((t) => (
                      <div key={t.id}>
                        <strong>
                          Wave {t.wave} · {t.id} · {t.title}
                        </strong>
                        <p>{t.instruction}</p>
                        <p>{t.acceptance}</p>
                        {t.fileIds?.map((id) => (
                          <p className="hint" key={id}>
                            Input · {data?.files?.find((f) => f.id === id)?.name ?? id}
                          </p>
                        ))}
                        <span className="hint">
                          {t.role} · {t.kind} · {t.context} context
                          {t.dependencies.length > 0 && " · After " + t.dependencies.join(", ")}
                        </span>
                      </div>
                    ))}
                    <details>
                      <summary>Exact PRD and verification checks</summary>
                      <pre>{project.markdown}</pre>
                    </details>
                    {document === "prd" && owner && project.status === "draft" && !unresolved && (
                      <p>
                        Approval applies only to this revision. Anvil scores must pass before you can click
                        Start.
                      </p>
                    )}
                  </>
                )}
                {error && <span role="alert">{error}</span>}
              </div>
              <div className="dialog-foot">
                {task ? (
                  task.status === "done" &&
                  task.result && (
                    <>
                      <button className="btn" onClick={() => download(task.id + ".md", task.result!)}>
                        Download
                      </button>
                      {task.code && (
                        <button
                          className="btn"
                          onClick={() =>
                            download(task.id + (task.kind === "python" ? ".py" : ".js"), task.code!)
                          }
                        >
                          Code
                        </button>
                      )}
                      {task.tests && (
                        <button
                          className="btn"
                          onClick={() =>
                            download(
                              task.id + (task.kind === "python" ? "_test.py" : ".test.js"),
                              task.tests!,
                            )
                          }
                        >
                          Tests
                        </button>
                      )}
                      <button
                        className="btn btn-primary"
                        onClick={() => {
                          dialog.current?.close();
                          onShare(task.id + " · " + task.title + "\n" + task.result);
                        }}
                      >
                        Add to chat draft
                      </button>
                    </>
                  )
                ) : (
                  <>
                    <button
                      className="btn"
                      onClick={() => download("PRD-plan-" + project.source + ".md", project.markdown)}
                    >
                      <Icon name="download" />
                      Download
                    </button>
                    {document === "prd" && owner && unresolved && (
                      <button className="btn btn-primary" form="prd-questions" type="submit" disabled={busy}>
                        Save answers
                      </button>
                    )}
                    {document === "prd" && owner && project.status === "draft" && !unresolved && (
                      <button disabled={busy} className="btn btn-primary" onClick={() => change("approve")}>
                        {revisedDraft ? "Approve revision " + project.revision : "Approve PRD"}
                      </button>
                    )}
                  </>
                )}
              </div>
            </div>
          )
        )}
      </dialog>
    </section>
  );
}
