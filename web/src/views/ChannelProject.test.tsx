import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { AnvilApiClient } from "../api";
import { ChannelProject } from "./ChannelProject";
import { ToolPicker } from "./WorkTools";

it("selects a whole MCP server, keeps hidden choices and shows partial selection", () => {
  const methods = ["mcp:anvil-rs.status", "mcp:anvil-rs.list_tasks"];
  const otherSelections = ["skill:guide1", "mcp:docs.find"];
  const catalog = [...methods, "mcp:docs.find", "mcp:docs.open", ...Array.from({ length: 7 }, (_, i) => "skill:guide" + i)];
  const view = render(<form><ToolPicker catalog={catalog} workers selected={otherSelections} /></form>);
  try {
    const values = () => new FormData(view.container.querySelector("form")!).getAll("workTools");
    const all = screen.getByRole("checkbox", { name: "All methods on anvil-rs" }) as HTMLInputElement;
    fireEvent.click(all);
    expect(values()).toEqual([...otherSelections, ...methods]);
    fireEvent.change(screen.getByLabelText("Find tools"), {target:{value:"list_tasks"}});
    fireEvent.click(screen.getByRole("checkbox", { name: "MCP · anvil-rs.list_tasks" }));
    expect(all.indeterminate).toBe(true);
    expect(values()).toEqual([...otherSelections, methods[0]]);
    fireEvent.click(all);
    expect(all.checked).toBe(true);
    fireEvent.click(all);
    expect(values()).toEqual(otherSelections);
    fireEvent.change(screen.getByLabelText("Find tools"), {target:{value:""}});
    expect((screen.getByRole("checkbox", { name: "All methods on docs" }) as HTMLInputElement).indeterminate).toBe(true);
  } finally { cleanup(); }
});

it("can save an empty selection when the last installed tool goes away", () => {
  const form = (catalog: string[]) => <form>
    <ToolPicker selected={["skill:removed", "plugin:docs"]} catalog={catalog} />
  </form>;
  const view = render(form(["plugin:docs"]));
  try {
    expect(screen.getByRole("img").children).toHaveLength(1);
    expect(screen.getByRole("status").textContent).toContain("Skill · removed");
    view.rerender(form([]));
    expect(screen.queryByRole("img")).toBeNull();
    const fields = new FormData(view.container.querySelector("form")!);
    expect(fields.has("toolCatalog")).toBe(true);
    expect(fields.getAll("workTools")).toEqual([]);
  } finally { cleanup(); }
});

it("shows the draft to participants and keeps approval separate from Start", async () => {
  const api = new AnvilApiClient();
  const actions: object[] = [];
  const revision = { source: 9, digest: "a".repeat(64), revision: 1 };
  let status = "draft";
  const mock = vi.spyOn(api, "channelProject").mockImplementation(async (_, body) => {
    if (body) {
      actions.push(body);
      status = status === "draft" ? "approved" : "running";
    }
    return {
      limits: { parallelism: 2 },
      projects: [
        {
          ...revision,
          status,
          title: "Storyboard",
          workbench: {origin:"https://bench.example.test",label:"Bench · general / demo"},
          summary: "Six shots",
          goals: [],
          requirements: [],
          tasks: [
            {
              id: "T001",
              title: "Write timing",
              role: "Editor",
              wave: 1,
              dependencies: [],
              status: "proposed",
            },
          ],
        },
      ],
    };
  });
  const props = { api, channel: "general", ref: null, onShare: vi.fn(), visible: true };
  try {
    const view = render(<ChannelProject {...props} owner={false} />);
    await screen.findByText("Storyboard");
    expect(screen.queryByText("Review PRD")).toBeNull();
    expect(screen.queryByLabelText("Dynamic agent settings")).toBeNull();
    expect(screen.queryByText(/Open in Anvil/)).toBeNull();
    view.rerender(<ChannelProject {...props} owner />);
    expect(screen.getByRole("link",{name:/Open in Anvil/}).getAttribute("href")).toBe("https://bench.example.test");
    expect((screen.getByLabelText("Local merge") as HTMLSelectElement).value).toBe("manual");
    expect(actions).toHaveLength(0);
    const dialog = view.container.querySelector("dialog")!;
    dialog.showModal = () => {
      dialog.open = true;
    };
    dialog.close = () => {
      dialog.open = false;
      fireEvent(dialog, new Event("close"));
    };
    fireEvent.click(screen.getByText("Review PRD"));
    expect(screen.queryByText("Start")).toBeNull();
    expect(actions).toEqual([]);
    fireEvent.click(screen.getByText("Approve PRD"));
    const start = await screen.findByText("Start");
    expect(actions).toEqual([{ action: "approve", ...revision }]);
    fireEvent.click(start);
    await waitFor(() => expect(actions[1]).toEqual({ action: "start", ...revision }));
  } finally {
    mock.mockRestore();
    cleanup();
  }
});

it("can start an approved project with offline Cargo checks", async () => {
  const api = new AnvilApiClient();
  const project = {
    source: 9, title: "Rust library", status: "approved", digest: "a".repeat(64), revision: 1,
    tasks: [{ id: "T001", title: "Check parsing", wave: 1, dependencies: [], status: "queued",
      scope: {paths: ["src/lib.rs"], suite: "cargo"} }],
  };
  const mock = vi.spyOn(api, "channelProject").mockResolvedValue({projects:[project], limits:{parallelism:1}});
  try {
    render(<ChannelProject api={api} channel="general" ref={null} onShare={vi.fn()} visible owner />);
    const start = await screen.findByRole("button", {name:"Start"});
    expect((start as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(start);
    expect(mock).toHaveBeenCalledWith("general", {action:"start", source:9, revision:1, digest:project.digest});
  } finally {
    cleanup();
    mock.mockRestore();
  }
});

it("lists every project and keeps scoring options scoped to the selected revision", async () => {
  const api = new AnvilApiClient();
  const projects = [3, 9].map((source) => ({
    source,
    title: "Plan " + source,
    status: "draft",
    digest: String(source),
    revision: 1,
    tasks: [{ id: "T001", title: "Design", wave: 1, dependencies: [], status: "proposed" }],
    scoring: { autoScore: true, autoSplit: true, splitAbove: 5 },
  }));
  const mock = vi.spyOn(api, "channelProject").mockResolvedValue({ projects, limits: { parallelism: 2 } });
  try {
    const { container } = render(
      <ChannelProject api={api} channel="general" ref={null} onShare={vi.fn()} visible owner />,
    );
    await screen.findByText("Plan 3");
    expect(screen.queryByText("Design")).toBeNull();
    fireEvent.click(screen.getByText("Plan 9"));
    expect(screen.getByText("Design")).toBeTruthy();
    expect(screen.queryByText("Plan 3")).toBeNull();
    const dialog = container.querySelector("dialog")!;
    dialog.showModal = () => {
      dialog.open = true;
    };
    dialog.close = () => {
      dialog.open = false;
      fireEvent(dialog, new Event("close"));
    };
    fireEvent.click(screen.getByText("Scoring"));
    expect((screen.getByLabelText("Auto-score after approval") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("Split above") as HTMLSelectElement).value).toBe("5");
    fireEvent.click(screen.getByLabelText("Auto-split complex tasks"));
    fireEvent.click(screen.getByText("Save settings"));
    await waitFor(() =>
      expect(mock).toHaveBeenLastCalledWith("general", {
        action: "scoring",
        source: 9,
        digest: "9",
        autoScore: true,
        autoSplit: false,
        splitAbove: 5,
      }),
    );
    fireEvent.click(screen.getByText(/All projects/));
    expect(screen.getByText("Plan 3")).toBeTruthy();
  } finally {
    cleanup();
    mock.mockRestore();
  }
});

it("shows the replacement IDs and requires explicit approval of the new revision before Start", async () => {
  const api = new AnvilApiClient();
  const revision = { source: 4, revision: 2, digest: "b".repeat(64) };
  const project = {
    ...revision,
    title: "Storyboard",
    goals: [],
    requirements: [],
    scoring: { autoScore: true, autoSplit: true, splitAbove: 5 },
    replacements: [{ id: "T001", title: "Sequence", points: 8, children: ["T002", "T003"] }],
    tasks: ["T002", "T003"].map((id, i) => ({
      id,
      title: "Shot " + i,
      dependencies: i ? ["T002"] : [],
      wave: i + 1,
      status: "proposed",
    })),
  };
  const mock = vi.spyOn(api, "channelProject").mockImplementation(async (_, body) => ({
    limits: { parallelism: 2 },
    projects: [
      {
        ...project,
        status: body ? "approved" : "draft",
        tasks: project.tasks.map((t) => ({ ...t, score: body ? { points: 5 } : undefined })),
      },
    ],
  }));
  try {
    const { container } = render(
      <ChannelProject api={api} channel="general" ref={null} onShare={vi.fn()} visible owner />,
    );
    const dialog = container.querySelector("dialog")!;
    dialog.showModal = () => {
      dialog.open = true;
    };
    dialog.close = () => {
      dialog.open = false;
      fireEvent(dialog, new Event("close"));
    };
    const review = await screen.findByText("Review revision 2");
    expect(screen.getByText("Wave 1").closest("details")?.open).toBe(true);
    const future = screen.getByText("Wave 2").closest("details")!;
    expect(future.open).toBe(false);
    fireEvent.click(screen.getByText("Wave 2"));
    expect(future.open).toBe(true);
    expect(future.contains(screen.getByText("Shot 1"))).toBe(true);
    fireEvent.click(review);
    expect(screen.getByText(/Sequence · 8 points/)).toBeTruthy();
    expect(screen.getByText("Replaced by T002, T003")).toBeTruthy();
    expect(screen.queryByText("Start")).toBeNull();
    expect(mock).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByText("Approve revision 2"));
    await screen.findByText("Start");
    expect(mock).toHaveBeenLastCalledWith("general", { action: "approve", ...revision });
    expect(mock).toHaveBeenCalledTimes(2);
  } finally {
    mock.mockRestore();
    cleanup();
  }
});

it("saves PRD answers as a new revision before showing approval", async () => {
  const api = new AnvilApiClient();
  const revision = { source: 2, digest: "b".repeat(64), revision: 1 };
  const actions: object[] = [];
  vi.spyOn(api, "channelProject").mockImplementation(async (_, body) => {
    if (body) actions.push(body);
    return {
      limits: { parallelism: 2 },
      projects: [
        {
          ...revision,
          status: "draft",
          title: "Design",
          tasks: [],
          goals: [],
          requirements: [],
          ...(actions.length
            ? { revision: 2, questions: [], decisions: ["Who will use it? Designers"] }
            : { questions: ["Who will use it?"] }),
        },
      ],
    };
  });
  try {
    const view = render(
      <ChannelProject api={api} ref={null} channel="general" onShare={vi.fn()} owner visible />,
    );
    const dialog = view.container.querySelector("dialog")!;
    dialog.showModal = () => {
      dialog.open = true;
    };
    dialog.close = () => {
      dialog.open = false;
      fireEvent(dialog, new Event("close"));
    };
    fireEvent.click(await screen.findByText("Review PRD"));
    expect(screen.queryByText("Approve PRD")).toBeNull();
    fireEvent.change(screen.getByLabelText("Who will use it?"), { target: { value: "Designers" } });
    fireEvent.click(screen.getByText("Save answers"));
    fireEvent.click(await screen.findByText("Review revision 2"));
    expect(screen.getByText("Approve revision 2")).toBeTruthy();
    expect(actions).toEqual([{ action: "answer", ...revision, answers: ["Designers"] }]);
  } finally {
    cleanup();
  }
});

it("adds folders, clones a selected repo and keeps the displayed PRD in its original folder", async () => {
  const api = new AnvilApiClient();
  const actions: object[] = [];
  const folders: {name:string;github?:string}[] = [{name:"Existing"}];
  let activeFolder = "Existing";
  const mock = vi.spyOn(api, "channelProject").mockImplementation(async (_, body) => {
    if (body) {
      actions.push(body);
      const change = body as { action: string; name?: string };
      activeFolder = change.name ?? "site";
      if (change.action !== "select-folder") folders.push({name: activeFolder, github: change.action === "clone-github" ? "example/site" : undefined});
    }
    return { directory: "workspaces/team", privateGithub: true, activeFolder, folders: [...folders],
      projects: [{ source: 1, status: "draft", workspaceFolder: "Existing", tasks: [], title: "Pinned",
        evidence: {commit:"abcde0123456", ranges:[{path:"src/site.js",first:4,last:12}]} }] };
  });
  const props = {api, channel:"team", ref:null, onShare:vi.fn(), visible:true};
  try {
    const view = render(<ChannelProject {...props} owner />);
    fireEvent.click(await screen.findByText(/Working directory/));
    fireEvent.click(screen.getByRole("button", {name:"New folder"}));
    fireEvent.change(screen.getByLabelText("Folder name"), {target:{value:"Assets"}});
    fireEvent.click(screen.getByRole("button", {name:"Create and use"}));
    await screen.findByText(/Working directory · Assets/);
    fireEvent.click(screen.getByRole("button", {name:"Clone GitHub repo"}));
    fireEvent.change(screen.getByLabelText("GitHub repository"), {target:{value:"example/site"}});
    fireEvent.click(screen.getByLabelText(/Private repo/));
    fireEvent.click(screen.getByRole("button", {name:"Clone and use"}));
    await screen.findByText(/Working directory · site/);
    fireEvent.click(screen.getByRole("button", {name:"Plan from repo"}));
    expect(props.onShare).toHaveBeenCalledWith(expect.stringMatching(/^@coordinator Review the active repo.*ask me.*tasks and waves/));
    expect(screen.getByText("Project folder · Existing")).toBeTruthy();
    fireEvent.click(screen.getByText("Reviewed 1 excerpt · abcde012"));
    expect(screen.getByText("src/site.js:4–12")).toBeTruthy();
    fireEvent.change(screen.getByRole("combobox", {name:/Folder for new PRDs/}), {target:{value:""}});
    await screen.findByText(/Working directory · Channel default/);
    expect(actions).toEqual([{action:"add-folder", name:"Assets"},
      {action:"clone-github", repository:"example/site", private:true},
      {action:"select-folder", name:""}]);
    view.rerender(<ChannelProject {...props} owner={false} />);
    expect(screen.queryByRole("button",{name:"Clone GitHub repo"})).toBeNull();
  } finally {
    mock.mockRestore();
    cleanup();
  }
});

it.each([false, true])("pins the owner's merge to the displayed diff and target (retry %s)", async retry => {
  let blocked = retry;
  const api = new AnvilApiClient();
  const revision = { source: 3, revision: 2, digest: "a".repeat(64) };
  const commit = "b".repeat(40), base = "c".repeat(40);
  const actions: object[] = [];
  vi.spyOn(api, "channelProject").mockImplementation(async (_, body) => {
    if (body) actions.push(body);
    return { limits: { contextTokens: 8192 },
      projects: [{ ...revision, title: "Timing", status: "review", tasks: [{
        id: "T001", title: "Change duration", wave: 1, status: "review", dependencies: [],
        testResult: { command: "node --test", passed: true, durationMs: 80, log: "ok" },
        commit, approvedCommit: retry ? commit : undefined, reviewBase: blocked ? undefined : base, diff: "-37\n+45", toolUsage: [{id:"skill:writing", bytes: 512}],
        workerContext: 2048,
      }] }] };
  });
  try {
    const view = render(<ChannelProject ref={null} api={api} channel="general" visible owner onShare={vi.fn()} />);
    const dialog = view.container.querySelector("dialog")!;
    dialog.showModal = () => { dialog.open = true; };
    dialog.close = () => { dialog.open = false; };
    fireEvent.click(await screen.findByText("Review changes · T001"));
    if (blocked) {
      expect((screen.getByText("Retry local merge") as HTMLButtonElement).disabled).toBe(true);
      expect(screen.queryByText("Request changes")).toBeNull();
      expect(screen.queryByText("+45")).toBeNull();
      blocked = false;
      fireEvent.click(screen.getByText("Refresh diff"));
    }
    expect(await screen.findByText("+45")).toBeTruthy();
    expect(screen.getByText(/Passed · node --test/)).toBeTruthy();
    expect(screen.getByRole("img", { name: /Tool context · 25.0%/ })).toBeTruthy();
    expect(actions).toHaveLength(0);
    fireEvent.click(screen.getByText(retry ? "Retry local merge" : "Approve & merge"));
    await waitFor(() => expect(actions).toEqual([{...revision, action: "review-task", task: "T001",
      decision: "merge", commit, base}]));
  } finally { cleanup(); }
});

it.each(["commit", "reviewBase"] as const)("requires a fresh review when the displayed %s changes", async field => {
  const api = new AnvilApiClient();
  const task = { id: "T001", title: "Timing", wave: 1, status: "review", dependencies: [],
    commit: "a".repeat(40), reviewBase: "b".repeat(40), diff: "-37\n+45" };
  const getProject = vi.spyOn(api, "channelProject").mockImplementation(async () => ({
    projects: [{ source: 3, revision: 2, digest: "a".repeat(64), title: "Film", status: "review", tasks: [{ ...task }] }],
  }));
  const panel = (update: number) => <ChannelProject api={api} channel="general" ref={null} visible owner
    update={update} onShare={vi.fn()} />;
  try {
    const view = render(panel(1));
    const dialog = view.container.querySelector("dialog")!;
    dialog.showModal = () => { dialog.open = true; };
    fireEvent.click(await screen.findByText("Review changes · T001"));
    expect(screen.getByRole("button", { name: "Approve & merge" })).toBeTruthy();
    task[field] = "c".repeat(40);
    view.rerender(panel(2));
    await screen.findByText(/Reopen the task to review it/);
    expect(screen.queryByRole("button", { name: "Approve & merge" })).toBeNull();
    expect(getProject.mock.calls.every(([, action]) => !action)).toBe(true);
  } finally { cleanup(); }
});

it("lets the owner restrict dynamic specialists to a brief", async () => {
  const api = new AnvilApiClient();
  const limits = { workerModel:"anvil/llm.primary", contextTokens:32768, lifetimeMinutes:60, parallelism:2 };
  const mock = vi.spyOn(api,"channelProject").mockResolvedValue({projects:[],limits,models:[limits.workerModel]});
  try {
    const view = render(<ChannelProject api={api} channel="general" ref={null} onShare={vi.fn()} visible owner />);
    const dialog = view.container.querySelector("dialog")!;
    dialog.showModal = () => { dialog.open = true; };
    dialog.close = () => { dialog.open = false; };
    await screen.findByText("Working directory");
    fireEvent.click(screen.getByLabelText("Dynamic agent settings"));
    const access = screen.getByLabelText("Specialist access") as HTMLSelectElement;
    expect(access.value).toBe("review");
    fireEvent.change(access, {target:{value:"brief"}});
    fireEvent.click(screen.getByText("Save settings"));
    expect(mock).toHaveBeenLastCalledWith("general",expect.objectContaining({action:"settings",specialistAccess:"brief"}));
  } finally { cleanup(); mock.mockRestore(); }
});

it("compares the source task with the proposed scope before saving", async () => {
  const api = new AnvilApiClient();
  const task = {id:"T001", wave:1, dependencies:[], title:"Implement report", scope:{paths:["board/src/lib.rs"],suite:"cargo"}};
  const preview = {source:7, digest:"a".repeat(64), plan:{title:"Report",summary:"Build",tasks:[task]},
    outline:[{...task,title:"Show totals"}]};
  const mock = vi.spyOn(api,"channelProject").mockResolvedValue({projects:[],draftPreview:preview,limits:{}});
  try {
    render(<ChannelProject api={api} channel="general" ref={null} onShare={vi.fn()} visible owner />);
    fireEvent.click(await screen.findByText(/Wave 1 · T001/));
    expect(screen.getByText(/Show totals/)).toBeTruthy();
    expect(screen.getByText(/board\/src\/lib.rs/)).toBeTruthy();
    expect(mock).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button",{name:"Save draft"}));
    expect(mock).toHaveBeenLastCalledWith("general",{action:"save-draft",source:7,digest:preview.digest});
  } finally {
    cleanup();
    mock.mockRestore();
  }
});
