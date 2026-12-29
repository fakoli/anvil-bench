import { useEffect, useState } from "react";
import type { AnvilApiClient } from "../api";
import { ToolMeter } from "./WorkTools";
import { ChatMarkdown } from "./ChatMarkdown";
import { Icon } from "../components/Icon";
import type { BoardPost, SwarmMember } from "./SwarmBoard";
import { download, type ProjectState } from "./ChannelProject";

export function agentLabel(member: SwarmMember) {
  return member.conversation?.startsWith("project:") && /^d\d+-t\d+-[a-f0-9]+$/.test(member.name)
    ? member.roleTitle.replace(/^Dynamic · /, "")
    : "@" + member.name;
}

type Props = {
  member: SwarmMember;
  owner: string;
  channel: string;
  posts: BoardPost[];
  api?: AnvilApiClient;
  close: () => void;
  mention?: () => void;
};

function timestamp(at?: number) {
  return (
    at &&
    new Date(at).toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    })
  );
}

export function AgentProfile({ member, owner, channel, posts, api, close, mention }: Props) {
  const dynamic = member.conversation?.startsWith("project:");
  const coordinator = member.name === "coordinator";
  const [tab, setTab] = useState(dynamic ? "Tasks" : "Chat");
  const [data, setData] = useState<ProjectState>();
  const [error, setError] = useState(false);
  const impact = data?.toolUsage?.[member.name];
  const loadWork = api && (dynamic || coordinator || !!member.budget.workTools?.length);
  useEffect(() => {
    if (!api || !loadWork) return;
    const controller = new AbortController();
    let timer: number;
    const refresh = async () => {
      try {
        const state = await api.channelProject<ProjectState>(channel, undefined, controller.signal);
        if (controller.signal.aborted) return;
        setData(state);
        setError(false);
        if (
          !member.archived &&
          state.projects.some((p) => p.status === "running" || p.tasks.some((t) => t.status === "working"))
        )
          timer = window.setTimeout(refresh, 2000);
      } catch {
        if (!controller.signal.aborted) setError(true);
      }
    };
    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [api, channel, loadWork, member.archived, member.tokensUsed]);
  const sessions = (data?.projects ?? [])
    .flatMap((project) =>
      [...project.tasks, ...(project.attempts ?? [])]
        .filter((t) => t.agent === member.name)
        .map((task) => ({ project, task })),
    )
    .sort((a, b) => (b.task.startedAt ?? 0) - (a.task.startedAt ?? 0));
  const files = sessions.flatMap(({ project, task }) =>
    (task.changedFiles ?? []).map((path) => ({
      path,
      source: project.source,
      commit: task.commit,
      task: task.id,
      text: task.scope && task.scope.paths.includes(path) ? task.diff : path.endsWith(".md")
        ? task.result && task.result + "\n"
        : /(_test\.py|\.test\.js)$/.test(path)
          ? task.tests
          : task.code,
    })),
  );
  if (coordinator)
    for (const project of data?.projects ?? [])
      files.push({
        path: project.draftPath ?? "draft.md",
        source: project.source,
        commit: undefined,
        task: "PRD",
        text: project.markdown,
      });
  const inputs = new Set(
    posts
      .filter((p) => p.from === member.name && p.requestId?.startsWith("chat:"))
      .map((p) => Number(p.requestId?.split(":")[1])),
  );
  const messages = posts.filter(
    (p) =>
      p.kind !== "system" &&
      p.kind !== "budget" &&
      (p.from.replace(/^@/, "") === member.name ||
        inputs.has(p.seq) ||
        (p.at >= member.joinedAt && p.mentions.includes(member.name))),
  );
  const tabs = [
    ...(dynamic ? [["Tasks", sessions.length] as const] : []),
    ["Chat", messages.length],
    ["Files", files.length],
  ] as const;
  return (
    <div className="dialog-shell agent-profile">
      <div className="dialog-head">
        <div>
          <h2>{agentLabel(member)}</h2>
          <span className="plan-meta">
            {agentLabel(member).startsWith("@") ? member.roleTitle : "@" + member.name} ·{" "}
            {member.archived ? "Archived" : member.paused ? "Paused" : "Active"} · {owner}
          </span>
        </div>
        <button type="button" aria-label="Close profile" className="btn btn-icon" onClick={close}>
          <Icon name="close" />
        </button>
      </div>
      <div className="profile-meta plan-meta">
        <span>{member.model ?? "Channel default"}</span> · {member.tokensUsed.toLocaleString()} tokens · #
        {channel}
      </div>
      <div className="profile-tabs">
        {tabs.map(([label, count]) => (
          <button key={label} aria-pressed={tab === label} onClick={() => setTab(label)}>
            {label} <span>{count}</span>
          </button>
        ))}
      </div>
      <div key={tab} className="dialog-body project-document">
        {!!member.budget.workTools?.length && impact && <ToolMeter usage={impact.segments} context={impact.context} />}
        {tab === "Chat" ? (
          messages.length ? (
            messages.map((p) => (
              <article key={p.seq}>
                <div className="plan-meta">
                  <strong>{p.from === member.name ? agentLabel(member) : p.from}</strong> #{p.seq} ·{" "}
                  {timestamp(p.at)}
                </div>
                <ChatMarkdown body={p.body} />
              </article>
            ))
          ) : (
            <p>No channel messages for this agent.</p>
          )
        ) : error ? (
          <p role="alert">Couldn’t load this agent’s work.</p>
        ) : loadWork && !data ? (
          <p role="status">Loading work…</p>
        ) : tab === "Tasks" ? (
          sessions.length ? (
            sessions.map(({ task, project }, i) => (
              <details key={project.source + "-" + task.id + "-" + task.startedAt} open={i === 0}>
                <summary>
                  {task.id} · {task.title}
                </summary>
                <div className="plan-meta">
                  Plan #{project.source} · {task.role} · {task.status} · {task.tokens ?? 0} tokens
                </div>
                <article>
                  <div className="plan-meta">
                    <strong>{task.brief || task.steps ? "Task brief" : "Saved assignment"}</strong>
                    {timestamp(task.startedAt)}
                  </div>
                  <p>{task.instruction}</p>
                  <p>{task.acceptance}</p>
                  {task.brief && (
                    <details>
                      <summary>Full input</summary>
                      <pre>{task.brief}</pre>
                    </details>
                  )}
                </article>
                {task.steps?.map((step, n) => (
                  <details key={n}>
                    <summary>
                      Step {n + 1} · {step.instruction}
                    </summary>
                    {step.brief && (
                      <details>
                        <summary>Full input</summary>
                        <pre>{step.brief}</pre>
                      </details>
                    )}
                    {step.result && <p>{step.result}</p>}
                  </details>
                ))}
                {task.result && (
                  <article>
                    <div className="plan-meta">
                      <strong>Worker response</strong>
                      {timestamp(task.finishedAt)}
                    </div>
                    <p>{task.result}</p>
                  </article>
                )}
                {task.testResult && <details><summary>{task.testResult.command} · {task.testResult.passed ? "Passed" : "Failed"}</summary>
                  <pre>{task.testResult.log}</pre></details>}
                {task.diff && (
                  <details>
                    <summary>Review changes{task.branch && " · " + task.branch}</summary>
                    <pre>{task.diff}</pre>
                  </details>
                )}
                {task.codeResponse && (
                  <details>
                    <summary>Full code response</summary>
                    <pre>{task.codeResponse}</pre>
                  </details>
                )}
                {task.error && <p role="alert">{task.error}</p>}
              </details>
            ))
          ) : (
            <p>No saved assignments.</p>
          )
        ) : files.length ? (
          files.map((file) => (
            <details key={file.source + "-" + file.path + "-" + file.commit}>
              <summary>{file.path}</summary>
              <div className="plan-meta">
                Plan #{file.source} · {file.task} {file.commit && " · " + file.commit.slice(0, 10)}
              </div>
              <code>
                plan-{file.source}/{file.path}
              </code>
              {file.text && (
                <>
                  <pre>{file.text}</pre>
                  <button
                    className="btn btn-sm"
                    onClick={() => download(file.path.split("/").pop()!, file.text!)}
                  >
                    Download
                  </button>
                </>
              )}
            </details>
          ))
        ) : (
          <p>No recorded file changes for this agent.</p>
        )}
      </div>
      {mention && !member.archived && !member.paused && (
        <div className="dialog-foot">
          <button className="btn btn-primary" onClick={mention}>
            Mention @{member.name}
          </button>
        </div>
      )}
    </div>
  );
}
