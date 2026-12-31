import { clearLocations } from "./chatLocation";
import { clearChatDrafts } from "./chatDrafts";
import { channelTimeline } from "./channelThreads";
import { chatQuestions } from "./InlineQuestions";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AnvilApiClient, CSRF_HEADER_NAME } from "../api";
import { StatePanel } from "./StatePanel";
import {
  SwarmBoard,
  extractMentions,
  type BoardPost,
  type SwarmMember,
} from "./SwarmBoard";
import type { WorkspaceSlotContext } from "../App";

afterEach(() => {
  clearChatDrafts();
  clearLocations();
  cleanup();
  vi.restoreAllMocks();
});

function createSseStream() {
  let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
  });
  return {
    stream,
    push(chunk: string) {
      controller?.enqueue(encoder.encode(chunk));
    },
    close() {
      controller?.close();
    },
  };
}

function makeSampleMembers(): SwarmMember[] {
  return [
    {
      name: "prd-lead",
      roleId: "prd-lead",
      roleTitle: "PRD Lead",
      roleSource: "anvil.state",
      conversation: "conv-prd-lead-1",
      workspaceMode: "inherit",
      worktreePath: null,
      model: "anvil/llm.primary",
      budget: {
        allowedProviders: ["anvil"],
        maxTokens: 200000,
        onLimit: "pause",
      },
      tokensUsed: 42000,
      paused: false,
      fallbackActive: false,
      archived: false,
      joinedAt: 1735200000000,
    },
    {
      name: "impl-1",
      roleId: "implementer",
      roleTitle: "Implementer",
      roleSource: "anvil.state",
      conversation: "conv-impl-1",
      workspaceMode: "branch",
      worktreePath: ".anvil-rs-worktrees/wt-t505",
      model: "anvil/llm.primary",
      budget: {
        allowedProviders: ["anvil"],
        maxTokens: 120000,
        onLimit: "pause",
      },
      tokensUsed: 94600,
      paused: false,
      fallbackActive: false,
      archived: false,
      joinedAt: 1735200001000,
    },
    {
      name: "verifier",
      roleId: "verifier",
      roleTitle: "Verifier",
      roleSource: "local",
      conversation: "conv-verifier-1",
      workspaceMode: "inherit",
      worktreePath: null,
      model: "anvil/llm.primary",
      budget: {
        allowedProviders: ["anvil"],
        maxTokens: 200000,
        onLimit: "fallback-local",
      },
      tokensUsed: 18500,
      paused: false,
      fallbackActive: false,
      archived: false,
      joinedAt: 1735200002000,
    },
  ];
}

function makeSamplePosts(): BoardPost[] {
  return [
    {
      seq: 1,
      at: 1735200010000,
      from: "prd-lead",
      kind: "brief",
      body: "@impl-1 claim bench-web-mvp:T505 in isolated worktree.",
      mentions: ["impl-1"],
      requestId: "req-1",
    },
    {
      seq: 2,
      at: 1735200020000,
      from: "impl-1",
      kind: "message",
      body: "Working on Control Room panes with @verifier standing by.",
      mentions: ["verifier"],
      requestId: "req-2",
    },
    {
      seq: 3,
      at: 1735200030000,
      from: "prd-lead",
      kind: "decision",
      body: "Decision D005: window board feed to 80 latest posts.",
      mentions: [],
      requestId: "req-3",
    },
    {
      seq: 4,
      at: 1735200040000,
      from: "verifier",
      kind: "review",
      body: "@impl-1 verified zero XSS vectors in post rendering.",
      mentions: ["impl-1"],
      requestId: "req-4",
    },
  ];
}

function makeSamplePrdsPayload() {
  return {
    prds: [
      {
        id: "PRD-bench-web-mvp",
        title: "Anvil Bench Web MVP",
        status: "approved",
        revision: 3,
        open_decisions: 2,
        ready_tasks: 1,
        active_claims: 2,
        conflict_count: 1,
      },
      {
        id: "PRD-bench-runtime",
        title: "Runtime & Storage",
        status: "completed",
        revision: 1,
        open_decisions: 0,
        conflict_count: 0,
      },
    ],
  };
}

function makeSampleTasksPayload() {
  return {
    prd: "PRD-bench-web-mvp",
    tasks: [
      {
        id: "T502",
        title: "Scaffold Vellum shell",
        status: "done",
        wave: 1,
        holder: "impl-0",
        dependencies: [],
      },
      {
        id: "T505",
        title: "Build 3-pane State & Swarm Control Room",
        status: "in_progress",
        wave: 2,
        holder: "impl-1",
        dependencies: ["T502"],
        worktree_path: ".anvil-rs-worktrees/wt-t505",
        branch: "agent/t505",
      },
      {
        id: "T506",
        title: "Operator Console Users & Grants",
        status: "blocked",
        wave: 2,
        holder: "impl-2",
        dependencies: ["T502"],
        conflict: true,
        conflict_reason: "Overlapping edit on shared view types",
        conflict_files: ["web/src/views/shared.ts"],
      },
    ],
  };
}

function createApiAndFetchFixture(options: {
  members?: SwarmMember[];
  posts?: BoardPost[];
  sseHandler?: (
    url: string,
    init?: RequestInit
  ) => Promise<Response> | Response;
  onPostMessage?: (body: Record<string, unknown>) => Promise<Response> | Response;
  onMemberMutation?: (
    body: Record<string, unknown>
  ) => Promise<Response> | Response;
  onReplay?: () => Promise<Response> | Response;
  swarmsResponse?: () => Promise<Response> | Response;
  prdsResponse?: () => Promise<Response> | Response;
  tasksResponse?: (prd: string) => Promise<Response> | Response;
} = {}) {
  const members = options.members ?? makeSampleMembers();
  const posts = options.posts ?? makeSamplePosts();
  const defaultSse = createSseStream();

  const mockFetch: typeof fetch = vi.fn(async (input, init) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();

    if (url.endsWith("/me/session")) {
      return new Response(
        JSON.stringify({
          principal: "human:" + "a".repeat(64),
          username: "alice",
          role: "member",
          csrf_token: "csrf1.valid.sig",
          expires_at: "2026-12-27T00:00:00Z",
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            [CSRF_HEADER_NAME]: "csrf1.valid.sig",
          },
        }
      );
    }

    if (url.includes("/me/state/prds")) {
      if (options.prdsResponse) return options.prdsResponse();
      return new Response(JSON.stringify(makeSamplePrdsPayload()), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.includes("/me/state/tasks")) {
      const prdParam = new URL(url, "https://bench.example.test").searchParams.get("prd") ?? "";
      if (options.tasksResponse) return options.tasksResponse(prdParam);
      return new Response(JSON.stringify(makeSampleTasksPayload()), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.split("?")[0].endsWith("/me/swarms") && method === "GET") {
      if (options.swarmsResponse) return options.swarmsResponse();
      return new Response(
        JSON.stringify({
          swarms: [
            {
              id: "sw-mvp",
              goal: "Ship First-Customer Web MVP",
              status: "active",
              policy: {
                defaultModel: "anvil/llm.primary",
                allowedProviders: ["anvil"],
                meteredProviders: ["external"],
                requireOptInForMetered: true,
                maxWorkers: 4,
                defaultOnLimit: "pause",
                defaultMaxTokens: 200000,
              },
              availableModels: [
                "anvil/llm.primary",
                "anvil/llm.fast",
                "external/metered-pro",
              ],
              members,
              posts,
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    if (url.includes("/board/events")) {
      if (options.sseHandler) {
        return options.sseHandler(url, init);
      }
      return new Response(defaultSse.stream, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    }

    if (url.includes("/board/posts") && method === "POST") {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<
        string,
        unknown
      >;
      if (options.onPostMessage) return options.onPostMessage(parsed);
      return new Response(
        JSON.stringify({
          seq: 10,
          at: 1735200100000,
          from: "alice",
          kind: parsed.kind ?? "message",
          body: parsed.body,
          mentions: [],
          requestId: parsed.request_id,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } }
      );
    }

    if (url.includes("/members") && method === "POST") {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<
        string,
        unknown
      >;
      if (options.onMemberMutation) return options.onMemberMutation(parsed);
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.includes("/replay") && method === "GET") {
      if (options.onReplay) return options.onReplay();
      return new Response(
        JSON.stringify({
          board_jsonl: '{"seq":1,"from":"prd-lead","body":"hello"}\n',
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    return new Response(JSON.stringify({ error: "not_found" }), {
      status: 404,
      headers: { "Content-Type": "application/json" },
    });
  });

  const api = new AnvilApiClient({ fetchImpl: mockFetch });
  api.setCsrfToken("csrf1.valid.sig");
  return { api, mockFetch, defaultSse };
}

describe("SwarmBoard — live SSE ordering, budget alerts, token meters, and 4-tab + More filtering", () => {
  it("streams live SSE posts in monotonic #seq order, highlights budget alerts, updates token meters, and aborts cleanly on unmount", async () => {
    const sse = createSseStream();
    let capturedSignal: AbortSignal | undefined;

    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: (_url, init) => {
        capturedSignal = init?.signal ?? undefined;
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    });

    const { unmount } = render(
      <SwarmBoard api={api} fetchImpl={mockFetch} batchWindowMs={5} />
    );

    await waitFor(() => {
      expect(screen.getByTestId("board-post-1")).toBeTruthy();
      expect(screen.getByTestId("sse-status").textContent).toContain("Live SSE");
    });

    // Push out-of-order #seq 6 then #seq 5 (budget alert) + member token update
    sse.push(
      `id: 6\nevent: board.post\ndata: ${JSON.stringify({
        seq: 6,
        at: 1735200060000,
        from: "verifier",
        kind: "system",
        body: "Clean check finished after @impl-1 budget alert.",
        mentions: ["impl-1"],
        requestId: "sse-6",
      })}\n\n`
    );
    sse.push(
      `id: 5\nevent: board.post\ndata: ${JSON.stringify({
        seq: 5,
        at: 1735200050000,
        from: "system",
        kind: "budget",
        body: "@coordinator @impl-1 reached 96% token cap (paused).",
        mentions: ["coordinator", "impl-1"],
        requestId: "sse-5",
      })}\n\n`
    );
    sse.push(
      `event: member.budget\ndata: ${JSON.stringify({
        name: "impl-1",
        tokensUsed: 115200,
        paused: true,
      })}\n\n`
    );

    await waitFor(() => {
      expect(screen.getByTestId("board-post-5")).toBeTruthy();
      expect(screen.getByTestId("board-post-6")).toBeTruthy();
    });

    // Verify strictly monotonic #seq ordering in DOM
    const feed = screen.getByTestId("board-feed");
    const seqLabels = Array.from(feed.querySelectorAll(".board-seq")).map((el) =>
      el.textContent?.trim()
    );
    expect(seqLabels).toEqual(["#1", "#2", "#3", "#4", "#5", "#6"]);

    // Verify budget alert highlighting and updated token meter
    const budgetPost = screen.getByTestId("board-post-5");
    expect(budgetPost.className).toContain("board-post-budget");
    expect(budgetPost.getAttribute("data-post-kind")).toBe("budget");
    expect(screen.getByTestId("bot-tokens-impl-1").textContent).toContain(
      "115,200 / 120,000"
    );

    // Filter with 4 primary tabs (All, Messages, Decisions, Reviews) + More popover (Briefs, Budget, System)
    fireEvent.click(screen.getByRole("tab", { name: /^Decisions/i }));
    expect(screen.getByTestId("board-post-3")).toBeTruthy();
    expect(screen.queryByTestId("board-post-1")).toBeNull();

    // Open More popover and choose Budget
    fireEvent.click(screen.getByRole("button", { name: /More/i }));
    fireEvent.click(screen.getByRole("menuitemradio", { name: /Budget/i }));
    expect(screen.getByTestId("board-post-5")).toBeTruthy();
    expect(screen.queryByTestId("board-post-3")).toBeNull();

    expect(screen.queryByRole("button", { name: /Archived agents/i })).toBeNull();

    // Clean abort on unmount
    expect(capturedSignal?.aborted).toBe(false);
    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

  it.each([["forbidden", 0], ["revoked", 1]] as const)(
    "clears denied board data and distinguishes %s from session loss",
    async (error, invalidations) => {
      const { api, mockFetch } = createApiAndFetchFixture({
        sseHandler: () => Response.json({ error }, { status: 403 }),
      });
      const invalidate = vi.fn();
      api.watchSession(await api.getSession(), invalidate);
      render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
      await screen.findByTestId("swarm-error");
      expect(screen.queryByLabelText("Board message")).toBeNull();
      expect(screen.queryByText("#sw-mvp")).toBeNull();
      expect(invalidate).toHaveBeenCalledTimes(invalidations);
    }
  );

  it("resumes SSE with Last-Event-ID and since query param on reconnect", async () => {
    const sseCalls: Array<{ url: string; lastEventId: string | null }> = [];
    let attempt = 0;

    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: (url, init) => {
        attempt += 1;
        const headers = new Headers(init?.headers);
        sseCalls.push({
          url,
          lastEventId: headers.get("Last-Event-ID"),
        });

        const sse = createSseStream();
        if (attempt === 1) {
          sse.push(
            `id: 7\nevent: board.post\ndata: ${JSON.stringify({
              seq: 7,
              at: 1735200070000,
              from: "prd-lead",
              kind: "message",
              body: "Before disconnect",
              mentions: [],
              requestId: "r-7",
            })}\n\n`
          );
          sse.close();
        }
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    });

    render(
      <SwarmBoard
        api={api}
        fetchImpl={mockFetch}
        batchWindowMs={5}
        reconnectBaseMs={20}
        reconnectMaxMs={40}
      />
    );

    await waitFor(() => {
      expect(sseCalls.length).toBeGreaterThanOrEqual(2);
    });

    // Initial connect resumes from initial max seq 4; reconnect resumes from seq 7
    expect(sseCalls[0].url).toContain("since=4");
    expect(sseCalls[0].lastEventId).toBe("4");
    expect(sseCalls[1].url).toContain("since=7");
    expect(sseCalls[1].lastEventId).toBe("7");
  });

  it("windows large boards safely and reveals earlier posts on demand", async () => {
    const manyPosts: BoardPost[] = Array.from({ length: 25 }, (_, i) => ({
      seq: i + 1,
      at: 1735200000000 + i * 1000,
      from: "impl-1",
      kind: "message",
      body: `Status update ${i + 1}`,
      mentions: [],
      requestId: `bulk-${i + 1}`,
    }));

    const { api, mockFetch } = createApiAndFetchFixture({ posts: manyPosts });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} windowSize={10} />);

    await waitFor(() => {
      expect(screen.getByTestId("board-post-25")).toBeTruthy();
    });

    expect(screen.queryByTestId("board-post-1")).toBeNull();
    expect(screen.getByText(/15 earlier windowed/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Load earlier posts/i }));
    expect(screen.getByTestId("board-post-10")).toBeTruthy();
  });
});

describe("SwarmBoard — Composer, Cmd/Ctrl+Enter, @ autocomplete, idempotency, and XSS safety", () => {
  it("keeps failed drafts per member and bench until an explicit retry succeeds", async () => {
    const submitted: unknown[] = [];
    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: () => new Response(createSseStream().stream, { headers: { "Content-Type": "text/event-stream" } }),
      onPostMessage: body => {
        submitted.push(body.request_id);
        return submitted.length === 1 ? Response.json({ error: "busy" }, { status: 503 }) :
          Response.json({ seq: 10, at: 1735200100000, from: "alice", ...body, requestId: body.request_id });
      },
    });
    const board = (principal: string, activeBenchId: string) => <SwarmBoard fetchImpl={mockFetch} context={{
      api, activeBenchId, session: { principal, username: principal, role: "member", csrf_token: "", expires_at: "" },
      bench: null, benches: null, theme: "light", navigate: vi.fn(), selectBench: vi.fn(), refreshBench: vi.fn(), notify: vi.fn(),
    }} />;
    const input = () => screen.getByLabelText("Board message") as HTMLTextAreaElement;
    const original = "  @lead\n\n## Proposal\nCheck `@all`  \n";
    const view = render(board("alice", "one"));
    await screen.findByTestId("board-post-1");
    fireEvent.change(input(), {target:{value:original}});
    fireEvent.change(screen.getByLabelText("Post category"), {target:{value:"brief"}});
    fireEvent.keyDown(input(), {key:"Enter", ctrlKey:true});
    await waitFor(() => expect(submitted).toHaveLength(1));
    await waitFor(() => expect(input().readOnly).toBe(false));
    const saved = Object.keys(sessionStorage).find(key => key.startsWith("bench.chatDraft."));
    expect(JSON.parse(sessionStorage.getItem(saved!)!).text).toBe(original);
    view.unmount();
    for (const [user, bench] of [["bob", "one"], ["alice", "two"]]) {
      const other = render(board(user, bench));
      await screen.findByTestId("board-post-1");
      expect(input().value).toBe("");
      other.unmount();
    }
    render(board("alice", "one"));
    await screen.findByTestId("board-post-1");
    expect(input().value).toBe(original);
    expect((screen.getByLabelText("Post category") as HTMLSelectElement).value).toBe("brief");
    expect(submitted).toHaveLength(1);
    fireEvent.keyDown(input(), {key:"Enter", ctrlKey:true});
    await waitFor(() => expect(input().value).toBe(""));
    expect(submitted).toEqual([submitted[0], submitted[0]]);
    expect(sessionStorage.getItem(saved!)).toBeNull();
  });

  it("formats selected text, previews literal code and keeps the posted Markdown intact", async () => {
    const { api, mockFetch } = createApiAndFetchFixture({});
    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
    const input = await screen.findByLabelText("Board message") as HTMLTextAreaElement;
    await screen.findByTestId("board-post-1");
    fireEvent.click(screen.getByRole("button", { name: "Format message" }));
    fireEvent.change(input, { target: { value: "Plan" } });
    input.select();
    fireEvent.change(screen.getByRole("combobox", { name: "Heading style" }), { target: { value: "## " } });
    expect(input.value).toBe("## Plan");
    input.setSelectionRange(3, 7);
    fireEvent.click(screen.getByRole("button", { name: "Bold" }));
    expect(input.value).toBe("## **Plan**");
    input.setSelectionRange(5, 9);
    fireEvent.click(screen.getByRole("button", { name: "Italic" }));
    expect(input.value).toBe("## ***Plan***");
    const body = input.value + "\nhttps://bench.example.test/@all\n\n- Ask [**@lead**](https://bench.example.test/docs(a)/@all)\n- `@all`\n\n> Next\n\n```md\n# **raw** @peer\n```\n\n![demo](https://bench.example.test/image)";
    fireEvent.change(input, { target: { value: body } });
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    const preview = screen.getByRole("region", { name: "Message preview" });
    expect(within(preview).getByRole("heading").textContent).toBe("Plan");
    expect(within(preview).getAllByRole("listitem")).toHaveLength(2);
    expect(preview.querySelector("blockquote")?.textContent).toBe("Next");
    expect(preview.querySelector("pre code")?.textContent).toBe("# **raw** @peer");
    expect(preview.querySelector("img")).toBeNull();
    expect(extractMentions(body)).toEqual(["lead"]);
    expect(input.value).toBe(body);
    fireEvent.keyDown(input, {key:"Enter", ctrlKey:true});
    const message = await screen.findByTestId("board-post-10");
    expect(message.querySelector("h4 em")?.textContent).toBe("Plan");
    expect(message.querySelector("a")?.textContent).toBe("https://bench.example.test/@all");
    expect(message.querySelector("a")?.querySelector("mark")).toBeNull();
    expect(message.querySelector("a strong mark")?.textContent).toBe("@lead");
    expect(message.querySelector("a button")).toBeNull();
    expect(message.querySelectorAll("mark")).toHaveLength(1);
    expect(message.querySelector("code")?.textContent).toBe("@all");
  });

  it("clears only my view, receives new posts and restores history without posting commands", async () => {
    const stream = createSseStream();
    const posted = vi.fn();
    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: () => new Response(stream.stream, { headers: { "Content-Type": "text/event-stream" } }),
      onPostMessage: posted,
    });
    render(<SwarmBoard api={api} fetchImpl={mockFetch} batchWindowMs={1} />);
    const input = await screen.findByLabelText("Board message") as HTMLTextAreaElement;
    const type = (value: string) => fireEvent.change(input, { target: { value } });
    const key = (key: string) => fireEvent.keyDown(input, { key });
    const first = await screen.findByTestId("board-post-1");
    type("/");
    const menu = screen.getByRole("listbox", { name: "Slash commands" });
    expect(within(menu).queryByText("/prd")).toBeNull();
    key("ArrowDown");
    expect(within(menu).getByRole("option", { selected: true }).textContent).toContain("/projects");
    key("Escape");
    expect(menu.isConnected).toBe(false);
    type("/cl");
    expect(screen.getAllByRole("option", { selected: true }).some(el => el.textContent?.includes("/clear"))).toBe(true);
    key("Tab");
    expect(input.value).toBe("/clear ");
    key("Enter");
    expect(first.hidden).toBe(true);
    expect(input.value).toBe("");
    const incoming = { ...makeSamplePosts()[0], seq: 5, requestId: "new-post", body: "New since clear" };
    stream.push("id: 5\nevent: board.post\ndata: " + JSON.stringify(incoming) + "\n\n");
    expect((await screen.findByTestId("board-post-5")).hidden).toBe(false);
    type("Keep this draft");
    fireEvent.click(screen.getByRole("button", { name: "Slash commands" }));
    fireEvent.click(screen.getByText("/restore"));
    expect(first.hidden).toBe(false);
    expect(input.value).toBe("Keep this draft");
    type("/prd #42");
    key("Enter");
    expect(screen.getByText(/channel owner can use/)).toBeTruthy();
    type("/clearr");
    key("Enter");
    expect(screen.getByText(/Unknown command/)).toBeTruthy();
    expect(posted).not.toHaveBeenCalled();
  });

  it("supports @ autocomplete, Ctrl+Enter submit, reuses deterministic request_id on retry, and renders XSS safely", async () => {
    const submittedPayloads: Array<Record<string, unknown>> = [];
    let shouldFailFirst = true;

    const { api, mockFetch } = createApiAndFetchFixture({
      onPostMessage: (body) => {
        submittedPayloads.push(body);
        if (shouldFailFirst) {
          shouldFailFirst = false;
          return new Response(
            JSON.stringify({ error: "backend_unavailable" }),
            { status: 503, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            seq: 5,
            at: 1735200090000,
            from: "alice",
            kind: body.kind ?? "message",
            body: body.body,
            mentions: ["verifier"],
            requestId: body.request_id,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("board-post-1")).toBeTruthy();
    });

    const textarea = screen.getByLabelText("Board message") as HTMLTextAreaElement;

    // Trigger inline @ autocomplete
    fireEvent.change(textarea, {
      target: { value: "Please review @ver", selectionStart: 18 },
    });

    const listbox = await screen.findByTestId("mention-autocomplete");
    expect(within(listbox).getByText("@verifier")).toBeTruthy();

    // Select @verifier with Enter
    fireEvent.keyDown(textarea, { key: "Enter" });
    expect(textarea.value).toBe("Please review @verifier ");

    // Append XSS payload and submit with Ctrl+Enter (first attempt fails 503)
    const xssPayload =
      '**Please review** @verifier <script>window.__xss=1</script><img src=x onerror="alert(1)">';
    fireEvent.change(textarea, {
      target: { value: xssPayload, selectionStart: xssPayload.length },
    });
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });

    await waitFor(() => {
      expect(submittedPayloads).toHaveLength(1);
      expect(screen.getByRole("alert").textContent).toMatch(/unavailable/i);
    });

    // Retry with Cmd+Enter: MUST reuse exact same request_id
    fireEvent.keyDown(textarea, { key: "Enter", metaKey: true });

    await waitFor(() => {
      expect(submittedPayloads).toHaveLength(2);
      expect(screen.getByTestId("board-post-5")).toBeTruthy();
    });

    expect(submittedPayloads[0].request_id).toBeTruthy();
    expect(submittedPayloads[1].request_id).toBe(submittedPayloads[0].request_id);

    // Verify XSS payload rendered as escaped text and @verifier highlighted as <mark>
    const posted = screen.getByTestId("board-post-5");
    expect(posted.querySelector("script")).toBeNull();
    expect(posted.querySelector(".board-body strong")?.textContent).toBe("Please review");
    expect(posted.querySelector("img")).toBeNull();
    expect(posted.textContent).toContain("<script>window.__xss=1</script>");
    const marks = Array.from(posted.querySelectorAll("mark.board-mention")).map(
      (m) => m.textContent
    );
    expect(marks).toContain("@verifier");
  });
});

describe("SwarmBoard — Scoped per-bot pending state, Archive/Restore, Open transcript, Hire, and Replay", () => {
  it("keeps sibling bot controls interactive while bot A request is in flight", async () => {
    let resolveBotA!: (resp: Response) => void;
    const botAPromise = new Promise<Response>((res) => {
      resolveBotA = res;
    });
    const mutations: Array<Record<string, unknown>> = [];

    const { api, mockFetch } = createApiAndFetchFixture({
      onMemberMutation: (body) => {
        mutations.push(body);
        if (body.name === "impl-1") {
          return botAPromise;
        }
        return new Response(
          JSON.stringify({ name: body.name, paused: body.action === "pause" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
      expect(screen.getByTestId("bot-card-verifier")).toBeTruthy();
    });

    // Pause bot A (@impl-1) — request stays in flight
    const pauseImplBtn = screen.getByRole("button", { name: "Pause @impl-1" });
    fireEvent.click(pauseImplBtn);

    await waitFor(() => {
      expect(pauseImplBtn.hasAttribute("disabled")).toBe(true);
      expect(pauseImplBtn.getAttribute("aria-busy")).toBe("true");
    });

    // Sibling bot B (@verifier) controls MUST remain completely enabled & interactive
    const pauseVerifierBtn = screen.getByRole("button", {
      name: "Pause @verifier",
    });
    const verifierModelSelect = screen.getByLabelText("Model for @verifier");
    const verifierTranscriptBtn = screen.getByRole("button", {
      name: "Open transcript for @verifier",
    });

    expect(pauseVerifierBtn.hasAttribute("disabled")).toBe(false);
    expect(verifierModelSelect.hasAttribute("disabled")).toBe(false);
    expect(verifierTranscriptBtn.hasAttribute("disabled")).toBe(false);

    // Click sibling bot B while bot A is still pending
    fireEvent.click(pauseVerifierBtn);
    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Resume @verifier" })
      ).toBeTruthy();
    });

    // Bot A is STILL pending until resolved
    expect(pauseImplBtn.hasAttribute("disabled")).toBe(true);

    resolveBotA(
      new Response(JSON.stringify({ name: "impl-1", paused: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Resume @impl-1" })
      ).toBeTruthy();
    });

    expect(mutations.map((m) => `${m.action}:${m.name}`)).toEqual([
      "pause:impl-1",
      "pause:verifier",
    ]);
  });

  it("requires <dialog> confirmation to archive, restores from Archived agents, invokes Open transcript, warns on metered models, hires role, and exports replay", async () => {
    const mutations: Array<Record<string, unknown>> = [];
    const onOpenConversation = vi.fn();
    const onBridgeMessage = vi.fn();
    let replayCalled = 0;

    const { api, mockFetch } = createApiAndFetchFixture({
      onMemberMutation: (body) => {
        mutations.push(body);
        if (body.action === "archive") {
          return new Response(
            JSON.stringify({ name: body.name, archived: true, paused: true }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (body.action === "restore") {
          return new Response(
            JSON.stringify({ name: body.name, archived: false, paused: false }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (body.action === "set_model") {
          return new Response(
            JSON.stringify({ name: body.name, model: body.model }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (body.action === "hire") {
          return new Response(
            JSON.stringify({
              name: body.name,
              roleId: body.roleId,
              roleTitle: "Implementer",
              roleSource: "local",
              conversation: "conv-new-bot",
              workspaceMode: body.workspaceMode,
              worktreePath: null,
              model: body.model,
              budget: body.budget,
              tokensUsed: 0,
              paused: false,
              fallbackActive: false,
              archived: false,
              joinedAt: 1735200200000,
            }),
            { status: 201, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
      onReplay: () => {
        replayCalled += 1;
        return new Response(
          JSON.stringify({
            board_jsonl: '{"seq":1,"from":"prd-lead","body":"hello"}\n',
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    render(
      <SwarmBoard
        api={api}
        fetchImpl={mockFetch}
        onOpenConversation={onOpenConversation}
        onBridgeMessage={onBridgeMessage}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });

    // Verify anvil.state provenance badge on inherited role
    expect(
      within(screen.getByTestId("bot-card-impl-1")).getByText("anvil.state")
    ).toBeTruthy();

    const card=screen.getByTestId("bot-card-impl-1");
    fireEvent.click(within(card).getByRole("button",{name:"View profile of @impl-1"}));
    const profile=screen.getByRole("dialog",{name:"Agent profile"});
    expect(within(profile).getByText(/@impl-1 claim bench-web-mvp/)).toBeTruthy();
    fireEvent.click(within(profile).getByText("Files"));
    expect(within(profile).getByText("No recorded file changes for this agent.")).toBeTruthy();
    fireEvent.click(within(profile).getByRole("button",{name:"Close profile"}));

    // Open transcript callback + postMessage bridge envelope
    fireEvent.click(
      screen.getByRole("button", { name: "Open transcript for @impl-1" })
    );
    expect(onOpenConversation).toHaveBeenCalledWith("conv-impl-1", "impl-1");
    expect(onBridgeMessage).toHaveBeenCalledWith({
      type: "anvil:open-conversation",
      payload: { conversationKey: "conv-impl-1" },
    });

    // Inline model switcher warns on metered provider before sending set_model
    const modelSelect = screen.getByLabelText("Model for @impl-1");
    fireEvent.change(modelSelect, { target: { value: "external/metered-pro" } });
    expect(screen.getByTestId("metered-warning-impl-1")).toBeTruthy();
    expect(mutations).toHaveLength(0);

    fireEvent.click(
      screen.getByRole("button", { name: "Confirm metered switch" })
    );
    await waitFor(() => {
      expect(mutations).toHaveLength(1);
    });
    expect(mutations[0]).toMatchObject({
      action: "set_model",
      name: "impl-1",
      model: "external/metered-pro",
      meteredOptIn: true,
    });

    // Archive @impl-1 via <dialog> confirmation
    fireEvent.click(screen.getByRole("button", { name: "Archive @impl-1" }));
    const archiveDialog = screen.getByTestId("archive-dialog");
    expect(archiveDialog.hasAttribute("open")).toBe(true);
    fireEvent.click(
      within(archiveDialog).getByRole("button", { name: "Confirm archive" })
    );

    await waitFor(() => {
      expect(screen.queryByTestId("bot-card-impl-1")).toBeNull();
    });

    // Open Archived agents disclosure and Restore @impl-1
    fireEvent.click(screen.getByRole("button", { name: /Archived agents \(1\)/i }));
    expect(screen.getByTestId("archived-bot-impl-1")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Restore @impl-1" }));

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });

    // + Add agent modal defaults to maxTokens 200000 and submits schema-valid hire
    fireEvent.click(screen.getByRole("button", { name: "+ Add agent" }));
    const hireDialog = screen.getByTestId("hire-dialog");
    expect(hireDialog.hasAttribute("open")).toBe(true);
    const maxTokensInput = within(hireDialog).getByLabelText(
      "Max tokens"
    ) as HTMLInputElement;
    expect(maxTokensInput.value).toBe("200000");

    fireEvent.change(within(hireDialog).getByLabelText("Agent handle"), {
      target: { value: "impl-2" },
    });
    fireEvent.change(within(hireDialog).getByLabelText("On token limit"), {
      target: { value: "fallback-local" },
    });
    fireEvent.click(within(hireDialog).getByRole("button", { name: "Add agent" }));

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-2")).toBeTruthy();
    });
    const hireCall = mutations.find((m) => m.action === "hire");
    expect(hireCall).toMatchObject({
      action: "hire",
      name: "impl-2",
      roleId: "implementer",
      workspaceMode: "branch",
      budget: {
        allowedProviders: ["anvil"],
        maxTokens: 200000,
        onLimit: "fallback-local",
      },
    });

    // Export replay trigger
    fireEvent.click(screen.getByRole("button", { name: "Export replay" }));
    await waitFor(() => {
      expect(replayCalled).toBe(1);
    });
  });
});

describe("StatePanel & recovery/empty states", () => {
  it("renders PRDs, revisions, open decisions, task waves, holders, dependencies, and conflict flags", async () => {
    const onFocusWorktree = vi.fn();
    const { api } = createApiAndFetchFixture();

    render(<StatePanel api={api} onFocusWorktree={onFocusWorktree} />);

    await waitFor(() => {
      expect(screen.getByTestId("state-wave-1")).toBeTruthy();
      expect(screen.getByTestId("state-wave-2")).toBeTruthy();
    });

    expect(screen.getByText("PRD-bench-web-mvp")).toBeTruthy();
    expect(screen.getByText("rev 3")).toBeTruthy();
    expect(screen.getByText("2 open decisions")).toBeTruthy();
    expect(screen.getByTestId("conflict-flag-T506")).toBeTruthy();
    expect(
      within(screen.getByTestId("state-task-T505")).getByText(/holder: @impl-1/i)
    ).toBeTruthy();
    expect(
      within(screen.getByTestId("state-task-T505")).getByText(/deps: T502/i)
    ).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", { name: "Focus worktree for T505" })
    );
    expect(onFocusWorktree).toHaveBeenCalledWith(
      ".anvil-rs-worktrees/wt-t505",
      "agent/t505"
    );
  });

  it("renders clean 503 unavailable state in StatePanel and zero-swarms / 403 states in SwarmBoard", async () => {
    const { api: unavailableApi } = createApiAndFetchFixture({
      prdsResponse: () =>
        new Response(JSON.stringify({ error: "backend_unavailable" }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        }),
    });

    render(<StatePanel api={unavailableApi} />);
    await waitFor(() => {
      expect(screen.getByTestId("state-error")).toBeTruthy();
      expect(screen.getByText(/State Unavailable/i)).toBeTruthy();
    });
    cleanup();

    const { api: emptySwarmApi, mockFetch: emptyFetch } = createApiAndFetchFixture({
      swarmsResponse: () =>
        new Response(JSON.stringify({ swarms: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    render(<SwarmBoard api={emptySwarmApi} fetchImpl={emptyFetch} />);
    await waitFor(() => {
      expect(screen.getByTestId("swarm-empty")).toBeTruthy();
    });
    cleanup();

    const { api: forbiddenApi, mockFetch: forbiddenFetch } = createApiAndFetchFixture({
      swarmsResponse: () =>
        new Response(JSON.stringify({ error: "forbidden" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        }),
    });
    render(<SwarmBoard api={forbiddenApi} fetchImpl={forbiddenFetch} />);
    await waitFor(() => {
      expect(screen.getByTestId("swarm-error")).toBeTruthy();
      expect(screen.getByText(/Access Denied/i)).toBeTruthy();
    });
  });

  it("enforces Vellum/Night CSS token hygiene, 12px font floor, and zero external CDNs", () => {
    const css = readFileSync(resolve(__dirname, "SwarmBoard.css"), "utf8");
    const tsx = readFileSync(resolve(__dirname, "SwarmBoard.tsx"), "utf8");
    const stateTsx = readFileSync(resolve(__dirname, "StatePanel.tsx"), "utf8");

    expect(css).not.toMatch(/https?:\/\//i);
    expect(css).not.toMatch(/font-size:\s*(?:[0-9]|10|11)px/i);
    expect(tsx).not.toContain("dangerouslySetInnerHTML");
    expect(stateTsx).not.toContain("dangerouslySetInnerHTML");
    expect(tsx).not.toMatch(/window\.confirm|window\.alert/);
  });
});

describe("SwarmBoard & StatePanel — Round 1 review regressions (F001–F012)", () => {
  it("F001: keeps default globalThis.fetch SSE connection alive across live state and filter re-renders", async () => {
    const sse = createSseStream();
    let sseConnectCount = 0;
    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: () => {
        sseConnectCount += 1;
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    });
    vi.stubGlobal("fetch", mockFetch);

    try {
      // Omit fetchImpl deliberately to exercise the defaultSseFetch code path.
      render(<SwarmBoard api={api} batchWindowMs={5} />);

      await waitFor(() => {
        expect(screen.getByTestId("sse-status").textContent).toContain("Live SSE");
      });

      // Trigger multiple re-renders via UI filters
      fireEvent.click(screen.getByRole("tab", { name: /^Messages/i }));
      fireEvent.click(screen.getByRole("tab", { name: /^All/i }));

      expect(sseConnectCount).toBe(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("F002: discards truncated EOF SSE frames without advancing Last-Event-ID or since cursor", async () => {
    const sseCalls: Array<{ url: string; lastEventId: string | null }> = [];
    let attempt = 0;

    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: (url, init) => {
        attempt += 1;
        const headers = new Headers(init?.headers);
        sseCalls.push({ url, lastEventId: headers.get("Last-Event-ID") });

        const sse = createSseStream();
        if (attempt === 1) {
          sse.push(
            `id: 5\nevent: board.post\ndata: ${JSON.stringify({
              seq: 5,
              at: 1735200050000,
              from: "prd-lead",
              kind: "message",
              body: "Complete post 5",
              mentions: [],
              requestId: "r-5",
            })}\n\n`
          );
          // Truncated frame at EOF (missing closing \n\n and cut JSON)
          sse.push(`id: 6\nevent: board.post\ndata: {"seq":6,"body":"cut`);
          sse.close();
        }
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    });

    render(
      <SwarmBoard
        api={api}
        fetchImpl={mockFetch}
        batchWindowMs={5}
        reconnectBaseMs={20}
        reconnectMaxMs={40}
      />
    );

    await waitFor(() => {
      expect(sseCalls.length).toBeGreaterThanOrEqual(2);
      expect(screen.getByTestId("board-post-5")).toBeTruthy();
    });

    expect(screen.queryByTestId("board-post-6")).toBeNull();
    // Cursor MUST resume from 5, NOT 6!
    expect(sseCalls[1].url).toContain("since=5");
    expect(sseCalls[1].lastEventId).toBe("5");
  });

  it("F003: local composer POST does not advance SSE resume cursor past intervening posts", async () => {
    const sseCalls: Array<{ url: string; lastEventId: string | null }> = [];
    const sseStreams: Array<ReturnType<typeof createSseStream>> = [];

    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: (url, init) => {
        const headers = new Headers(init?.headers);
        sseCalls.push({ url, lastEventId: headers.get("Last-Event-ID") });

        const sse = createSseStream();
        sseStreams.push(sse);
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
      onPostMessage: (body) =>
        new Response(
          JSON.stringify({
            seq: 6,
            at: 1735200060000,
            from: "alice",
            kind: body.kind ?? "message",
            body: body.body,
            mentions: [],
            requestId: body.request_id,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        ),
    });

    render(
      <SwarmBoard
        api={api}
        fetchImpl={mockFetch}
        batchWindowMs={5}
        reconnectBaseMs={60}
        reconnectMaxMs={120}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId("sse-status").textContent).toContain("Live SSE");
    });

    // Drop SSE while at seq=4
    sseStreams[0]?.close();

    // Post locally during backoff; server returns seq=6 because another bot posted seq=5
    const textarea = screen.getByLabelText("Board message");
    fireEvent.change(textarea, { target: { value: "My post during reconnect" } });
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });

    await waitFor(() => {
      expect(screen.getByTestId("board-post-6")).toBeTruthy();
      expect(sseCalls.length).toBeGreaterThanOrEqual(2);
    });

    // SSE reconnect MUST resume from 4 (NOT 6) so seq=5 is never skipped
    expect(sseCalls[1].url).toContain("since=4");
    expect(sseCalls[1].lastEventId).toBe("4");

    // Replay seq=5 and duplicate seq=6 over SSE
    sseStreams[1]?.push(
      `id: 5\nevent: board.post\ndata: ${JSON.stringify({
        seq: 5,
        at: 1735200050000,
        from: "impl-1",
        kind: "message",
        body: "Intervening post 5",
        mentions: [],
        requestId: "other-5",
      })}\n\n`
    );

    await waitFor(() => {
      expect(screen.getByTestId("board-post-5")).toBeTruthy();
    });
  });

  it("F004 & F005: resets transient state across swarm switches and mints fresh request_id when editing a failed post", async () => {
    const submittedPayloads: Array<Record<string, unknown>> = [];
    let failCount = 2;

    const { api, mockFetch } = createApiAndFetchFixture({
      swarmsResponse: () =>
        new Response(
          JSON.stringify({
            swarms: [
              {
                id: "sw-alpha",
                goal: "Alpha goal",
                status: "active",
                policy: {
                  defaultModel: "anvil/llm.primary",
                  allowedProviders: ["anvil"],
                  meteredProviders: ["external"],
                  requireOptInForMetered: true,
                  maxWorkers: 4,
                  defaultOnLimit: "pause",
                },
                availableModels: ["anvil/llm.primary", "external/metered-pro"],
                members: makeSampleMembers(),
                posts: makeSamplePosts(),
              },
              {
                id: "sw-beta",
                goal: "Beta goal",
                status: "active",
                policy: {
                  defaultModel: "anvil/llm.primary",
                  allowedProviders: ["anvil"],
                  meteredProviders: ["external"],
                  requireOptInForMetered: true,
                  maxWorkers: 4,
                  defaultOnLimit: "pause",
                },
                availableModels: ["anvil/llm.primary", "external/metered-pro"],
                members: makeSampleMembers(),
                posts: [],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
      onPostMessage: (body) => {
        submittedPayloads.push(body);
        if (failCount > 0) {
          failCount -= 1;
          return new Response(JSON.stringify({ error: "backend_unavailable" }), {
            status: 503,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            seq: 9,
            at: 1735200090000,
            from: "alice",
            kind: body.kind ?? "message",
            body: body.body,
            mentions: [],
            requestId: body.request_id,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });

    // Trigger metered warning on sw-alpha and a failed composer post
    fireEvent.change(screen.getByLabelText("Model for @impl-1"), {
      target: { value: "external/metered-pro" },
    });
    expect(screen.getByTestId("metered-warning-impl-1")).toBeTruthy();

    const textarea = screen.getByLabelText("Board message") as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: "Original failed draft" } });
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });

    await waitFor(() => {
      expect(submittedPayloads).toHaveLength(1);
    });

    // F005: retry identical draft -> MUST reuse exact request_id
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });
    await waitFor(() => {
      expect(submittedPayloads).toHaveLength(2);
    });
    expect(submittedPayloads[1].request_id).toBe(submittedPayloads[0].request_id);

    // F005: edit draft body -> MUST mint a NEW request_id
    fireEvent.change(textarea, { target: { value: "Edited draft body" } });
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });
    await waitFor(() => {
      expect(submittedPayloads).toHaveLength(3);
    });
    expect(submittedPayloads[2].request_id).not.toBe(submittedPayloads[0].request_id);

    // Put draft text + metered warning back before switching swarms
    fireEvent.change(textarea, { target: { value: "Unsent alpha draft" } });

    // F004: switch to sw-beta -> draft & metered warning MUST reset cleanly
    fireEvent.change(screen.getByLabelText("Select swarm board"), {
      target: { value: "sw-beta" },
    });
    await waitFor(() => {
      expect((screen.getByLabelText("Board message") as HTMLTextAreaElement).value).toBe("");
      expect(screen.queryByTestId("metered-warning-impl-1")).toBeNull();
    });
  });

  it("F006 & F010: supports bot named 'constructor' cleanly and rejects reserved handle 'all' in Hire modal", async () => {
    const mutations: Array<Record<string, unknown>> = [];
    const members: SwarmMember[] = [
      {
        ...makeSampleMembers()[0],
        name: "constructor",
        roleTitle: "Constructor Bot",
      },
    ];

    const { api, mockFetch } = createApiAndFetchFixture({
      members,
      onMemberMutation: (body) => {
        mutations.push(body);
        return new Response(JSON.stringify({ name: body.name, paused: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-constructor")).toBeTruthy();
    });

    // F006: bot named "constructor" MUST NOT be stuck busy/disabled
    const pauseBtn = screen.getByRole("button", { name: "Pause @constructor" });
    expect(pauseBtn.hasAttribute("disabled")).toBe(false);
    fireEvent.click(pauseBtn);

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Resume @constructor" })
      ).toBeTruthy();
    });

    // F010: Hire modal rejects reserved handle "all" without calling /members
    fireEvent.click(screen.getByRole("button", { name: "+ Add agent" }));
    const hireDialog = screen.getByTestId("hire-dialog");
    fireEvent.change(within(hireDialog).getByLabelText("Agent handle"), {
      target: { value: "all" },
    });
    fireEvent.click(within(hireDialog).getByRole("button", { name: "Add agent" }));

    expect(within(hireDialog).getByRole("alert").textContent).toMatch(/reserved/i);
    expect(mutations.filter((m) => m.action === "hire")).toHaveLength(0);
  });

  it("F007: preserves arrival order when members.snapshot follows an older member.update in the same SSE batch", async () => {
    const sse = createSseStream();
    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: () =>
        new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        }),
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} batchWindowMs={10} />);

    await waitFor(() => {
      expect(screen.getByTestId("bot-tokens-impl-1")).toBeTruthy();
    });

    const snapshotMembers = makeSampleMembers().map((m) =>
      m.name === "impl-1" ? { ...m, tokensUsed: 50000 } : m
    );

    // Push older patch BEFORE newer members.snapshot in the same batch
    sse.push(
      `event: member.update\ndata: ${JSON.stringify({ name: "impl-1", tokensUsed: 111 })}\n\n` +
        `event: members.snapshot\ndata: ${JSON.stringify({ members: snapshotMembers })}\n\n`
    );

    await waitFor(() => {
      expect(screen.getByTestId("bot-tokens-impl-1").textContent).toContain(
        "50,000 / 120,000"
      );
    });
  });

  it("F008: exports 1-record, empty, and multi-record NDJSON replay with a single fetch and zero reformatting", async () => {
    const exportedBlobs: Array<{ text: string; type: string }> = [];
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});

    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      if (blob instanceof Blob) {
        const reader = new FileReader();
        reader.onload = () => {
          exportedBlobs.push({
            text: typeof reader.result === "string" ? reader.result : "",
            type: blob.type,
          });
        };
        reader.readAsText(blob);
      }
      return "blob:test-replay";
    });
    URL.revokeObjectURL = vi.fn();

    try {
      const scenarios = [
        '{"seq":1,"from":"prd-lead","body":"single-line"}\n',
        "",
        '{"seq":1,"from":"prd-lead","body":"line-1"}\n{"seq":2,"from":"impl-1","body":"line-2"}\n',
      ];

      for (const ndjson of scenarios) {
        let replayFetches = 0;
        const notify = vi.fn();
        const { api, mockFetch } = createApiAndFetchFixture({
          onReplay: () => {
            replayFetches += 1;
            return new Response(ndjson, {
              status: 200,
              headers: { "Content-Type": "application/x-ndjson" },
            });
          },
        });

        render(<SwarmBoard api={api} fetchImpl={mockFetch} notify={notify} />);
        await waitFor(() => {
          expect(
            screen
              .getByRole("button", { name: "Export replay" })
              .hasAttribute("disabled")
          ).toBe(false);
        });

        fireEvent.click(screen.getByRole("button", { name: "Export replay" }));
        await waitFor(() => {
          expect(notify).toHaveBeenCalledWith(
            expect.stringContaining("board.jsonl"),
            "ok"
          );
        });
        expect(replayFetches).toBe(1);
        cleanup();
      }

      await waitFor(() => {
        expect(exportedBlobs).toHaveLength(3);
      });
      expect(exportedBlobs[0]).toEqual({
        text: '{"seq":1,"from":"prd-lead","body":"single-line"}\n',
        type: "application/x-ndjson",
      });
      expect(exportedBlobs[1]).toEqual({
        text: "",
        type: "application/x-ndjson",
      });
      expect(exportedBlobs[2]).toEqual({
        text: '{"seq":1,"from":"prd-lead","body":"line-1"}\n{"seq":2,"from":"impl-1","body":"line-2"}\n',
        type: "application/x-ndjson",
      });
    } finally {
      clickSpy.mockRestore();
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }
  });

  it("F009, F011, F012: StatePanel clears stale counts on failed switch, parses string conflict flags strictly, and ignores unknown task statuses", async () => {
    const { api } = createApiAndFetchFixture({
      tasksResponse: (prd) => {
        if (prd === "PRD-bench-runtime") {
          return new Response(JSON.stringify({ error: "backend_unavailable" }), {
            status: 503,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            prd,
            tasks: [
              {
                id: "T601",
                title: "False string conflict should not flag",
                status: "cancelled",
                wave: 1,
                conflict: "false",
              },
              {
                id: "T602",
                title: "Zero string conflict should not flag",
                status: "archived",
                wave: 1,
                conflict_flag: "0",
              },
              {
                id: "T603",
                title: "True conflict task",
                status: "blocked",
                wave: 1,
                conflict: true,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    render(<StatePanel api={api} />);

    await waitFor(() => {
      expect(screen.getByTestId("state-task-T601")).toBeTruthy();
    });

    // F011: string "false" and "0" MUST NOT produce conflict flags
    expect(screen.queryByTestId("conflict-flag-T601")).toBeNull();
    expect(screen.queryByTestId("conflict-flag-T602")).toBeNull();
    expect(screen.getByTestId("conflict-flag-T603")).toBeTruthy();

    // F012: unknown statuses ("cancelled", "archived") MUST NOT inflate Ready count
    const countsRegion = screen.getByLabelText("Task status counts");
    const readyCell = within(countsRegion).getByText("Ready").closest(".state-count-cell");
    expect(readyCell?.textContent).toContain("0");
    expect(within(countsRegion).getByText("Conflicts")).toBeTruthy();

    // F009: switch to PRD-bench-runtime (503) -> stale Conflicts count & prior tasks MUST clear
    fireEvent.click(screen.getByText("PRD-bench-runtime"));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toBeTruthy();
    });
    expect(screen.queryByTestId("state-task-T603")).toBeNull();
    expect(within(countsRegion).queryByText("Conflicts")).toBeNull();
  });

  it("F013: changing windowSize updates visible limit without discarding unsent drafts or metered confirmations", async () => {
    const manyPosts: BoardPost[] = Array.from({ length: 12 }, (_, i) => ({
      seq: i + 1,
      at: 1735200000000 + i * 1000,
      from: "impl-1",
      kind: "message",
      body: `Post ${i + 1}`,
      mentions: [],
      requestId: `w-${i + 1}`,
    }));
    const { api, mockFetch } = createApiAndFetchFixture({ posts: manyPosts });

    const { rerender } = render(
      <SwarmBoard api={api} fetchImpl={mockFetch} windowSize={10} />
    );

    await waitFor(() => {
      expect(screen.getByTestId("board-post-12")).toBeTruthy();
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });

    const textarea = screen.getByLabelText("Board message") as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: "Keep this unsent draft" } });
    fireEvent.change(screen.getByLabelText("Model for @impl-1"), {
      target: { value: "external/metered-pro" },
    });
    expect(screen.getByTestId("metered-warning-impl-1")).toBeTruthy();

    // Change windowSize prop on the same swarm
    rerender(<SwarmBoard api={api} fetchImpl={mockFetch} windowSize={5} />);

    // Visible limit updated (only latest 5 posts shown), while draft & metered warning remain intact!
    expect(screen.getByTestId("board-post-12")).toBeTruthy();
    expect(screen.queryByTestId("board-post-7")).toBeNull();
    expect(
      (screen.getByLabelText("Board message") as HTMLTextAreaElement).value
    ).toBe("Keep this unsent draft");
    expect(screen.getByTestId("metered-warning-impl-1")).toBeTruthy();
  });

  it("F014: delayed POST response from before A -> B -> A swarm switch does not wipe the newer draft on A", async () => {
    let resolveDeferredPost!: (res: Response) => void;
    const deferredPost = new Promise<Response>((resolve) => {
      resolveDeferredPost = resolve;
    });

    const { api, mockFetch } = createApiAndFetchFixture({
      swarmsResponse: () =>
        new Response(
          JSON.stringify({
            swarms: [
              {
                id: "sw-a",
                goal: "Swarm A",
                status: "active",
                policy: {
                  defaultModel: "anvil/llm.primary",
                  allowedProviders: ["anvil"],
                  meteredProviders: [],
                  requireOptInForMetered: true,
                  maxWorkers: 4,
                  defaultOnLimit: "pause",
                },
                availableModels: ["anvil/llm.primary"],
                members: makeSampleMembers(),
                posts: makeSamplePosts(),
              },
              {
                id: "sw-b",
                goal: "Swarm B",
                status: "active",
                policy: {
                  defaultModel: "anvil/llm.primary",
                  allowedProviders: ["anvil"],
                  meteredProviders: [],
                  requireOptInForMetered: true,
                  maxWorkers: 4,
                  defaultOnLimit: "pause",
                },
                availableModels: ["anvil/llm.primary"],
                members: makeSampleMembers(),
                posts: [],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
      onPostMessage: () => deferredPost,
    });

    render(<SwarmBoard fetchImpl={mockFetch} context={{
      api, activeBenchId: "one", session: { principal: "alice", username: "alice", role: "member", csrf_token: "", expires_at: "" },
      bench: null, benches: null, theme: "light", navigate: vi.fn(), selectBench: vi.fn(), refreshBench: vi.fn(), notify: vi.fn(),
    }} />);

    await waitFor(() => {
      expect(screen.getByTestId("board-post-1")).toBeTruthy();
    });

    // Start slow POST on Swarm A
    const textarea = screen.getByLabelText("Board message") as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: "Old slow post on A" } });
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });

    await waitFor(() => {
      expect(
        screen.getByRole("button", { name: "Posting…" }).hasAttribute("disabled")
      ).toBe(true);
    });

    // Switch A -> B -> A while original POST is still in flight
    const swarmSelect = screen.getByLabelText("Select swarm board");
    fireEvent.change(swarmSelect, { target: { value: "sw-b" } });
    fireEvent.change(swarmSelect, { target: { value: "sw-a" } });

    expect((screen.getByLabelText("Board message") as HTMLTextAreaElement).value).toBe("Old slow post on A");
    // Type a brand-new draft on A
    fireEvent.change(screen.getByLabelText("Board message"), {
      target: { value: "Fresh newer draft on A" },
    });

    // Now resolve the stale pre-switch POST from A
    await act(async () => {
      resolveDeferredPost(
        new Response(
          JSON.stringify({
            seq: 99,
            at: 1735200990000,
            from: "alice",
            kind: "message",
            body: "Old slow post on A",
            mentions: [],
            requestId: "stale-a",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        )
      );
      await new Promise((r) => setTimeout(r, 20));
    });

    // Verify the newer draft on A is untouched
    expect(
      (screen.getByLabelText("Board message") as HTMLTextAreaElement).value
    ).toBe("Fresh newer draft on A");
  });

  it("F015: allows hiring handle 'coordinator' while still rejecting reserved handle 'all'", async () => {
    const mutations: Array<Record<string, unknown>> = [];
    const { api, mockFetch } = createApiAndFetchFixture({
      onMemberMutation: (body) => {
        mutations.push(body);
        return new Response(
          JSON.stringify({
            name: body.name,
            roleId: body.roleId,
            roleTitle: "PRD Lead",
            roleSource: "local",
            conversation: "conv-coordinator",
            workspaceMode: body.workspaceMode,
            worktreePath: null,
            model: body.model,
            budget: body.budget,
            tokensUsed: 0,
            paused: false,
            fallbackActive: false,
            archived: false,
            joinedAt: 1735200300000,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        );
      },
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "+ Add agent" }));
    const hireDialog = screen.getByTestId("hire-dialog");

    // Reserved handle "all" is rejected
    fireEvent.change(within(hireDialog).getByLabelText("Agent handle"), {
      target: { value: "all" },
    });
    fireEvent.click(within(hireDialog).getByRole("button", { name: "Add agent" }));
    expect(within(hireDialog).getByRole("alert").textContent).toMatch(/reserved/i);
    expect(mutations).toHaveLength(0);

    // Store-supported handle "coordinator" succeeds
    fireEvent.change(within(hireDialog).getByLabelText("Agent handle"), {
      target: { value: "coordinator" },
    });
    fireEvent.click(within(hireDialog).getByRole("button", { name: "Add agent" }));

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-coordinator")).toBeTruthy();
    });
    expect(mutations).toHaveLength(1);
    expect(mutations[0]).toMatchObject({ action: "hire", name: "coordinator" });
  });
});

describe("SwarmBoard & StatePanel — T905 full integration requirements", () => {
  it("opens Edit budget dialog, submits update_budget + force resume, and unlocks a paused bot", async () => {
    const mutations: Array<Record<string, unknown>> = [];
    const pausedMembers = makeSampleMembers().map((m) =>
      m.name === "impl-1"
        ? { ...m, tokensUsed: 120000, paused: true }
        : m
    );

    const { api, mockFetch } = createApiAndFetchFixture({
      members: pausedMembers,
      onMemberMutation: (body) => {
        mutations.push(body);
        if (body.action === "update_budget") {
          return new Response(
            JSON.stringify({
              ok: true,
              action: "update_budget",
              member: {
                ...pausedMembers[1],
                budget: body.budget,
                paused: true,
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (body.action === "resume") {
          return new Response(
            JSON.stringify({
              ok: true,
              action: "resume",
              member: {
                ...pausedMembers[1],
                budget: {
                  allowedProviders: ["anvil"],
                  maxTokens: 300000,
                  onLimit: "fallback-local",
                },
                paused: false,
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });

    const editBtn = screen.getByRole("button", { name: "Agent settings for @impl-1" });
    fireEvent.click(editBtn);

    const dialog = screen.getByTestId("budget-dialog");
    expect(dialog.hasAttribute("open")).toBe(true);

    fireEvent.change(within(dialog).getByLabelText("Max tokens"), {
      target: { value: "300000" },
    });
    fireEvent.change(within(dialog).getByLabelText("On token limit"), {
      target: { value: "fallback-local" },
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: /Resume agent/i })
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Save settings" }));

    await waitFor(() => {
      expect(screen.getByTestId("bot-tokens-impl-1").textContent).toContain(
        "120,000 / 300,000"
      );
      expect(screen.getByRole("button", { name: "Pause @impl-1" })).toBeTruthy();
    });

    expect(mutations).toHaveLength(2);
    expect(mutations[0]).toMatchObject({
      action: "update_budget",
      name: "impl-1",
      force: true,
      budget: {
        allowedProviders: ["anvil"],
        maxTokens: 300000,
        onLimit: "fallback-local",
      },
    });
    expect(mutations[1]).toMatchObject({
      action: "resume",
      name: "impl-1",
      force: true,
    });
  });

  it("downloads BOTH board.jsonl and members.json on Export replay", async () => {
    const downloadedFiles: Array<{ filename: string; type: string; text: string }> = [];
    const origCreateObjectURL = URL.createObjectURL;
    const origRevokeObjectURL = URL.revokeObjectURL;
    const pendingBlobs: Array<{ blob: Blob; url: string }> = [];

    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      const url = `blob:dual-${pendingBlobs.length}`;
      if (blob instanceof Blob) {
        pendingBlobs.push({ blob, url });
      }
      return url;
    });
    URL.revokeObjectURL = vi.fn();

    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(function (this: HTMLAnchorElement) {
        const entry = pendingBlobs.find((b) => b.url === this.href);
        if (entry) {
          const reader = new FileReader();
          const filename = this.download;
          reader.onload = () => {
            downloadedFiles.push({
              filename,
              type: entry.blob.type,
              text: typeof reader.result === "string" ? reader.result : "",
            });
          };
          reader.readAsText(entry.blob);
        }
      });

    try {
      const notify = vi.fn();
      const { api, mockFetch } = createApiAndFetchFixture({
        onReplay: () =>
          new Response(
            JSON.stringify({
              boardId: "sw-mvp",
              board_jsonl: '{"seq":1,"from":"prd-lead","body":"hello"}\n',
              members_json: '[{"name":"prd-lead","roleId":"prd-lead"}]',
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          ),
      });

      render(<SwarmBoard api={api} fetchImpl={mockFetch} notify={notify} />);

      await waitFor(() => {
        expect(
          screen
            .getByRole("button", { name: "Export replay" })
            .hasAttribute("disabled")
        ).toBe(false);
      });

      fireEvent.click(screen.getByRole("button", { name: "Export replay" }));

      await waitFor(() => {
        expect(downloadedFiles).toHaveLength(2);
      });

      expect(downloadedFiles[0]).toEqual({
        filename: "swarm-sw-mvp-board.jsonl",
        type: "application/x-ndjson",
        text: '{"seq":1,"from":"prd-lead","body":"hello"}\n',
      });
      expect(downloadedFiles[1]).toEqual({
        filename: "swarm-sw-mvp-members.json",
        type: "application/json",
        text: '[{"name":"prd-lead","roleId":"prd-lead"}]',
      });
    } finally {
      clickSpy.mockRestore();
      URL.createObjectURL = origCreateObjectURL;
      URL.revokeObjectURL = origRevokeObjectURL;
    }
  });

  it("accepts { boardId, board } response shape cleanly on board fetch", async () => {
    const { api, mockFetch } = createApiAndFetchFixture({
      swarmsResponse: () =>
        new Response(
          JSON.stringify({
            boardId: "sw-nested",
            board: {
              goal: "Nested board contract goal",
              status: "active",
              members: makeSampleMembers(),
              posts: makeSamplePosts(),
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByText("Nested board contract goal")).toBeTruthy();
      expect(screen.getByTestId("board-post-1")).toBeTruthy();
      expect(screen.getByTestId("bot-card-impl-1")).toBeTruthy();
    });
  });

  it("splits SSE cursor: id: 100 member.updated updates Last-Event-ID without advancing ?since=, and handles member.updated/member.budget_limit/board.updated/policy.updated", async () => {
    const sseCalls: Array<{ url: string; lastEventId: string | null }> = [];
    let attempt = 0;

    const { api, mockFetch } = createApiAndFetchFixture({
      sseHandler: (url, init) => {
        attempt += 1;
        const headers = new Headers(init?.headers);
        sseCalls.push({ url, lastEventId: headers.get("Last-Event-ID") });

        const sse = createSseStream();
        if (attempt === 1) {
          // Non-post event with high numeric id: 100 MUST update Last-Event-ID to "100"
          // while keeping ?since= anchored to BoardPost.seq = 4!
          sse.push(
            `id: 100\nevent: member.updated\ndata: ${JSON.stringify({
              boardId: "sw-mvp",
              member: { name: "impl-1", tokensUsed: 98000, paused: false },
            })}\n\n`
          );
          sse.push(
            `id: 101\nevent: member.budget_limit\ndata: ${JSON.stringify({
              boardId: "sw-mvp",
              member: { name: "verifier", tokensUsed: 200000, paused: true },
              alertPost: {
                seq: 5,
                at: 1735200055000,
                from: "system",
                kind: "budget",
                body: "@verifier hit maxTokens limit.",
                mentions: ["verifier"],
                requestId: "budget-5",
              },
            })}\n\n`
          );
          sse.push(
            `id: 102\nevent: board.updated\ndata: ${JSON.stringify({
              boardId: "sw-mvp",
              board: { status: "paused", goal: "Updated goal via board.updated" },
            })}\n\n`
          );
          sse.push(
            `id: 103\nevent: policy.updated\ndata: ${JSON.stringify({
              policy: {
                defaultModel: "anvil/llm.fast",
                allowedProviders: ["anvil"],
                meteredProviders: [],
                requireOptInForMetered: true,
                maxWorkers: 6,
                defaultOnLimit: "pause",
                defaultMaxTokens: 250000,
              },
            })}\n\n`
          );
          sse.close();
        }
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    });

    render(
      <SwarmBoard
        api={api}
        fetchImpl={mockFetch}
        batchWindowMs={5}
        reconnectBaseMs={20}
        reconnectMaxMs={40}
      />
    );

    await waitFor(() => {
      expect(sseCalls.length).toBeGreaterThanOrEqual(2);
      expect(screen.getByText("Updated goal via board.updated")).toBeTruthy();
      expect(screen.getByTestId("board-post-5")).toBeTruthy();
      expect(screen.getByText("3 / 6 agents")).toBeTruthy();
    });

    // Reconnect MUST have Last-Event-ID: 103 while ?since= stays anchored to BoardPost.seq 5 (NOT 103!)
    expect(sseCalls[1].lastEventId).toBe("103");
    expect(sseCalls[1].url).toContain("since=5");
    expect(sseCalls[1].url).not.toContain("since=103");
  });

  it("reloads cleanly with ?bench_id= when context.activeBenchId changes without stale cross-bench SSE or task requests (F001, F002)", async () => {
    const requestedUrls: string[] = [];
    const trackingFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      const parsed = new URL(url, "https://bench.example.test");
      const benchId = parsed.searchParams.get("bench_id") ?? "";

      if (parsed.pathname.endsWith("/me/swarms")) {
        const isBeta = benchId === "sb-beta";
        return new Response(
          JSON.stringify({
            swarms: [
              {
                id: isBeta ? "sw-beta" : "sw-alpha",
                goal: isBeta ? "Beta goal" : "Alpha goal",
                status: "active",
                policy: {
                  defaultModel: "anvil/llm.primary",
                  allowedProviders: ["anvil"],
                  meteredProviders: [],
                  requireOptInForMetered: true,
                  maxWorkers: 4,
                  defaultOnLimit: "pause",
                },
                members: makeSampleMembers(),
                posts: isBeta ? [] : makeSamplePosts(),
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (parsed.pathname.endsWith("/me/state/prds")) {
        const isBeta = benchId === "sb-beta";
        return new Response(
          JSON.stringify({
            prds: [
              {
                id: isBeta ? "PRD-beta" : "PRD-alpha",
                title: isBeta ? "Beta PRD" : "Alpha PRD",
                status: "approved",
                revision: 1,
                open_decisions: 0,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (parsed.pathname.endsWith("/me/state/tasks")) {
        return new Response(JSON.stringify({ tasks: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (parsed.pathname.includes("/board/events")) {
        return new Response(createSseStream().stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      }

      return new Response(JSON.stringify({ error: "not_found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    });

    const trackedApi = new AnvilApiClient({ fetchImpl: trackingFetch });
    trackedApi.setCsrfToken("csrf1.valid.sig");

    const makeContext = (activeBenchId: string): WorkspaceSlotContext => ({
      api: trackedApi,
      session: null,
      bench: null,
      benches: null,
      activeBenchId,
      theme: "light",
      navigate: vi.fn(),
      selectBench: vi.fn(async () => true),
      refreshBench: vi.fn(async () => {}),
      notify: vi.fn(),
    });

    const { rerender } = render(
      <SwarmBoard context={makeContext("sb-alpha")} fetchImpl={trackingFetch} />
    );

    await waitFor(() => {
      expect(
        requestedUrls.some((u) =>
          u.includes("/me/swarms/sw-alpha/board/events?bench_id=sb-alpha&since=4")
        )
      ).toBe(true);
      expect(
        requestedUrls.some((u) =>
          u.includes("/me/state/tasks?prd=PRD-alpha&bench_id=sb-alpha")
        )
      ).toBe(true);
    });

    rerender(
      <SwarmBoard context={makeContext("sb-beta")} fetchImpl={trackingFetch} />
    );

    await waitFor(() => {
      expect(
        requestedUrls.some((u) => u.includes("/me/swarms?bench_id=sb-beta"))
      ).toBe(true);
      expect(
        requestedUrls.some((u) => u.includes("/me/state/prds?bench_id=sb-beta"))
      ).toBe(true);
      expect(
        requestedUrls.some((u) =>
          u.includes("/me/swarms/sw-beta/board/events?bench_id=sb-beta")
        )
      ).toBe(true);
      expect(
        requestedUrls.some((u) =>
          u.includes("/me/state/tasks?prd=PRD-beta&bench_id=sb-beta")
        )
      ).toBe(true);
    });

    // F001: sb-beta MUST NEVER open SSE with stale sw-alpha or stale since=4
    expect(
      requestedUrls.some(
        (u) =>
          u.includes("bench_id=sb-beta") &&
          (u.includes("sw-alpha") || u.includes("since=4"))
      )
    ).toBe(false);

    // F002: sb-beta MUST NEVER query listStateTasks with stale PRD-alpha
    expect(
      requestedUrls.some(
        (u) => u.includes("bench_id=sb-beta") && u.includes("prd=PRD-alpha")
      )
    ).toBe(false);
  });

  it("F003 & F004: sends follow-up force resume when update_budget omits member and merges partial policy.updated without clobbering", async () => {
    const mutations: Array<Record<string, unknown>> = [];
    const sseCalls: Array<{ url: string; lastEventId: string | null }> = [];
    let attempt = 0;

    const pausedMembers = makeSampleMembers().map((m) =>
      m.name === "impl-1" ? { ...m, tokensUsed: 120000, paused: true } : m
    );

    const { api, mockFetch } = createApiAndFetchFixture({
      members: pausedMembers,
      onMemberMutation: (body) => {
        mutations.push(body);
        // Intentionally omit `member` from update_budget response to test F003 fallback
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
      sseHandler: (url, init) => {
        attempt += 1;
        const headers = new Headers(init?.headers);
        sseCalls.push({ url, lastEventId: headers.get("Last-Event-ID") });

        const sse = createSseStream();
        if (attempt === 1) {
          // Partial policy.updated (only maxWorkers) MUST preserve meteredProviders: ["external"]
          sse.push(
            `id: 200\nevent: policy.updated\ndata: ${JSON.stringify({
              policy: { maxWorkers: 8 },
            })}\n\n`
          );
          // Malformed policy.updated with zero valid fields MUST be ignored & NOT advance Last-Event-ID
          sse.push(
            `id: 201\nevent: policy.updated\ndata: ${JSON.stringify({
              policy: { maxWorkers: -5 },
            })}\n\n`
          );
          sse.close();
        }
        return new Response(sse.stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    });

    render(
      <SwarmBoard
        api={api}
        fetchImpl={mockFetch}
        batchWindowMs={5}
        reconnectBaseMs={20}
        reconnectMaxMs={40}
      />
    );

    await waitFor(() => {
      expect(screen.getByText("3 / 8 agents")).toBeTruthy();
      expect(sseCalls.length).toBeGreaterThanOrEqual(2);
    });

    // F004: Last-Event-ID stopped at 200 (malformed 201 rejected) and meteredProviders preserved
    expect(sseCalls[1].lastEventId).toBe("200");
    fireEvent.change(screen.getByLabelText("Model for @impl-1"), {
      target: { value: "external/metered-pro" },
    });
    expect(screen.getByTestId("metered-warning-impl-1")).toBeTruthy();

    // F003: Edit budget with force resume when update_budget returns { ok: true } without member
    fireEvent.click(screen.getByRole("button", { name: "Agent settings for @impl-1" }));
    const dialog = screen.getByTestId("budget-dialog");
    fireEvent.change(within(dialog).getByLabelText("Max tokens"), {
      target: { value: "250000" },
    });
    fireEvent.click(
      within(dialog).getByRole("checkbox", { name: /Resume agent/i })
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Save settings" }));

    await waitFor(() => {
      expect(mutations).toHaveLength(2);
    });
    expect(mutations[0]).toMatchObject({ action: "update_budget", name: "impl-1", force: true });
    expect(mutations[1]).toMatchObject({ action: "resume", name: "impl-1", force: true });
  });

  it("parses anvil-rs web 0.1.0 v2 shapes (ref.prd_id, dependency_refs, needs_review) and uses anvil-rs prd parse hint", async () => {
    const { api } = createApiAndFetchFixture({
      prdsResponse: () =>
        new Response(
          JSON.stringify({
            prds: [
              {
                ref: { prd_id: "PRD-v2-shape" },
                title: "Anvil State v2 PRD",
                status: "approved",
                revision: 4,
                open_decisions: 1,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
      tasksResponse: () =>
        new Response(
          JSON.stringify({
            tasks: [
              {
                ref: { prd_id: "PRD-v2-shape", task_id: "T905" },
                title: "Integrate SwarmBoard v2",
                status: "needs_review",
                wave: 3,
                holder: "impl-1",
                dependency_refs: [
                  { prd_id: "PRD-v2-shape", task_id: "T903" },
                  { prd_id: "PRD-other", task_id: "T100" },
                ],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
    });

    render(<StatePanel api={api} />);

    await waitFor(() => {
      expect(screen.getByText("PRD-v2-shape")).toBeTruthy();
      expect(screen.getByTestId("state-task-T905")).toBeTruthy();
    });

    const taskRow = screen.getByTestId("state-task-T905");
    expect(within(taskRow).getByText("NEEDS REVIEW")).toBeTruthy();
    expect(
      within(taskRow).getByText(/deps: T903, PRD-other:T100/i)
    ).toBeTruthy();

    // Review count includes needs_review
    const countsRegion = screen.getByLabelText("Task status counts");
    const reviewCell = within(countsRegion)
      .getByText("Review")
      .closest(".state-count-cell");
    expect(reviewCell?.textContent).toContain("1");

    cleanup();

    // Empty state uses anvil-rs prd parse (not legacy anvil-rs prd init)
    const { api: emptyApi } = createApiAndFetchFixture({
      prdsResponse: () =>
        new Response(JSON.stringify({ prds: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });

    render(<StatePanel api={emptyApi} />);
    await waitFor(() => {
      expect(screen.getByTestId("state-empty")).toBeTruthy();
    });
    expect(screen.getByTestId("state-empty").textContent).toContain(
      "anvil-rs prd parse"
    );
    expect(screen.getByTestId("state-empty").textContent).not.toContain(
      "anvil-rs prd init"
    );
  });

  it("enforces ARIA toolbar, PRIMARY_FILTER_TABS, roving tabindex on tablists, and Escape focus restoration", async () => {
    const { api, mockFetch } = createApiAndFetchFixture();
    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("board-post-1")).toBeTruthy();
    });

    // role="toolbar" on action bar and filter bar
    expect(screen.getByRole("toolbar", { name: "Swarm actions" })).toBeTruthy();
    expect(
      screen.getByRole("toolbar", { name: "Board post filters" })
    ).toBeTruthy();

    // PRIMARY_FILTER_TABS strictly All, Messages, Decisions, Reviews
    const filterTablist = screen.getByRole("tablist", {
      name: "Filter board posts",
    });
    const tabs = within(filterTablist).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent?.replace(/\d+$/, "").trim())).toEqual([
      "All",
      "Messages",
      "Decisions",
      "Reviews",
    ]);

    // Roving tabindex: only active tab has tabIndex=0, others -1
    expect(tabs[0].getAttribute("tabindex")).toBe("0");
    expect(tabs[1].getAttribute("tabindex")).toBe("-1");
    expect(tabs[2].getAttribute("tabindex")).toBe("-1");
    expect(tabs[3].getAttribute("tabindex")).toBe("-1");

    tabs[0].focus();
    fireEvent.keyDown(tabs[0], { key: "ArrowRight" });
    expect(document.activeElement).toBe(tabs[1]);
    expect(tabs[1].getAttribute("aria-selected")).toBe("true");
    expect(tabs[1].getAttribute("tabindex")).toBe("0");
    expect(tabs[0].getAttribute("tabindex")).toBe("-1");

    fireEvent.keyDown(tabs[1], { key: "End" });
    expect(document.activeElement).toBe(tabs[3]);
    expect(tabs[3].getAttribute("aria-selected")).toBe("true");

    fireEvent.keyDown(tabs[3], { key: "Home" });
    expect(document.activeElement).toBe(tabs[0]);
    expect(tabs[0].getAttribute("aria-selected")).toBe("true");

    // Escape closes More popover and restores focus to More trigger
    const moreBtn = screen.getByRole("button", { name: /More/i });
    fireEvent.click(moreBtn);
    expect(screen.getByRole("menu", { name: "Additional post filters" })).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(
      screen.queryByRole("menu", { name: "Additional post filters" })
    ).toBeNull();
    expect(document.activeElement).toBe(moreBtn);

    // Escape closes Edit budget dialog and restores focus to trigger
    const editBudgetBtn = screen.getByRole("button", {
      name: "Agent settings for @impl-1",
    });
    fireEvent.click(editBudgetBtn);
    const budgetDialog = screen.getByTestId("budget-dialog");
    expect(budgetDialog.hasAttribute("open")).toBe(true);
    fireEvent.keyDown(budgetDialog, { key: "Escape" });
    expect(budgetDialog.hasAttribute("open")).toBe(false);
    expect(document.activeElement).toBe(editBudgetBtn);
  });

  it("matches backend case-sensitive extractMentions parity with zero false-positive <mark> highlights", async () => {
    const trickyBody =
      "Ignore @Verifier, bob+dev@example.test, @@verifier, and @implOne; wake @verifier and @impl-1.";
    expect(extractMentions(trickyBody)).toEqual(["verifier", "impl-1"]);

    const { api, mockFetch } = createApiAndFetchFixture({
      posts: [
        {
          seq: 1,
          at: 1735200010000,
          from: "prd-lead",
          kind: "message",
          body: trickyBody,
          mentions: ["verifier", "impl-1"],
          requestId: "req-parity-1",
        },
      ],
    });

    render(<SwarmBoard api={api} fetchImpl={mockFetch} />);

    await waitFor(() => {
      expect(screen.getByTestId("board-post-1")).toBeTruthy();
    });

    const post = screen.getByTestId("board-post-1");
    const marks = Array.from(post.querySelectorAll("mark.board-mention")).map(
      (m) => m.textContent
    );
    expect(marks).toEqual(["@verifier", "@impl-1"]);
  });
});

it("starts in chat and keeps the composer available when panels switch or close", async () => {
  const { api, mockFetch } = createApiAndFetchFixture();
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  const composer = await screen.findByLabelText("Board message");
  const members = screen.getByRole("button", { name: /^Members/ });
  const projects = screen.getByRole("button", { name: /^Projects?$/ });
  expect(screen.getByRole("tab", { name: /^Chat/, selected: true })).toBeTruthy();
  expect(screen.getByRole("log", { name: "Board post stream" }).contains(composer)).toBe(false);
  expect(members.getAttribute("aria-expanded")).toBe("false");
  expect(projects.getAttribute("aria-expanded")).toBe("false");
  fireEvent.change(composer, { target: { value: "Draft in progress" } });
  fireEvent.click(members);
  expect(members.getAttribute("aria-expanded")).toBe("true");
  fireEvent.click(projects);
  expect(members.getAttribute("aria-expanded")).toBe("false");
  expect(projects.getAttribute("aria-expanded")).toBe("true");
  fireEvent.click(projects);
  expect(projects.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(screen.getByRole("tab", { name: /^Members/ }));
  expect(screen.getByRole("tab", { name: /^Members/, selected: true })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: /^Chat/ }));
  expect(screen.getByDisplayValue("Draft in progress")).toBe(composer);
});

it("only removes the owner's local caps after saving the bench preference", async () => {
  const [lead] = makeSampleMembers();
  const visitor = { ...lead, name: "motion", owner: { id: "guest", username: "bob" } };
  let savedLimits: unknown;
  let rejectSave = true;
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ viewerId: "bench", agentChat: true,
      policy: { ownerTokenBudgetsEnabled: true },
      workTools: ["plugin:docs", "skill:writing", "mcp:anvil-rs.status"],
      swarms: [{ id: "design", members: [lead, visitor], posts: [] }] }),
    onMemberMutation: body => {
      if (body.action === "join") return Response.json({ member: lead });
      if (body.action === "update_budget") {
        savedLimits = body.budget;
        return Response.json({ ok: true });
      }
      if (rejectSave) return Response.json({});
      expect(body.action).toBe("set_owner_budgets");
      return Response.json({ policy: { ownerTokenBudgetsEnabled: body.enabled } });
    },
  });
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  vi.spyOn(api, "getSwarmBoard").mockResolvedValue({
    toolSizes: {"skill:writing": 85},
    promptLayers: {"prd-lead":{role:"Lead requirements",routing:"Wait for answers",roster:"#1 @prd-lead"}},
  });
  const toggle = await screen.findByLabelText(/Limit tokens for my local agents/) as HTMLInputElement;
  expect(toggle.checked).toBe(true);
  fireEvent.click(toggle);
  await screen.findByText(/Couldn’t save token budgets/);
  expect(toggle.checked).toBe(true);
  rejectSave = false;
  fireEvent.click(toggle);
  await waitFor(() => expect(screen.getByTestId("bot-tokens-prd-lead").textContent).toContain("Unlimited"));
  expect(screen.queryByLabelText("Token budget for @prd-lead")).toBeNull();
  expect(screen.getByTestId("bot-tokens-motion").textContent).toContain("200,000");
  fireEvent.click(screen.getByRole("button", { name: "Agent settings for @prd-lead" }));
  const dialog = within(screen.getByTestId("budget-dialog"));
  expect(dialog.queryByLabelText("Max tokens")).toBeNull();
  fireEvent.change(dialog.getByLabelText("Participation"), {target:{value:"proactive"}});
  fireEvent.change(dialog.getByLabelText("Reply length"), {target:{value:"brief"}});
  fireEvent.change(dialog.getByLabelText("Cooldown (seconds)"), {target:{value:"0"}});
  fireEvent.click(dialog.getByLabelText("Ask follow-up questions"));
  const protectedLayers = (await dialog.findByText("Lead requirements")).closest("details")!;
  for (const layer of ["Lead requirements", "Wait for answers", "#1 @prd-lead"]) {
    expect(within(protectedLayers).getByText(layer)).toBeTruthy();
    expect(dialog.queryByDisplayValue(layer)).toBeNull();
  }
  expect(protectedLayers.querySelector("input, textarea, [contenteditable=true]")).toBeNull();
  const instructions = dialog.getByLabelText("Additional instructions") as HTMLTextAreaElement;
  fireEvent.change(instructions, { target: { value: "é".repeat(1025) } });
  expect(instructions.validity.valid).toBe(false);
  fireEvent.change(dialog.getByLabelText("Additional instructions"), {target:{value:"Use bullets."}});
  expect(instructions.validity.valid).toBe(true);
  fireEvent.change(dialog.getByLabelText("When to use this agent"), {target:{value:"Product discovery"}});
  const thinking = dialog.getByLabelText("Thinking level") as HTMLSelectElement;
  expect(thinking.value).toBe("auto");
  fireEvent.change(thinking, { target: { value: "high" } });
  fireEvent.input(dialog.getByLabelText("Context window (tokens)"), { target: { value: "4096" } });
  for (const title of ["Plugins", "Skills", "MCP · anvil-rs"]) fireEvent.click(dialog.getByText(title));
  for (const label of ["Plugin · docs", "Skill · writing", "MCP · anvil-rs.status"])
    fireEvent.click(dialog.getByLabelText(label));
  const meter = dialog.getByRole("img", { name: /Context reserved/ });
  expect(meter.children).toHaveLength(7);
  expect(dialog.getByText("85 B · 2.1%")).toBeTruthy();
  expect(Array.from(meter.children, el => el.getAttribute("title")?.split(" · ").slice(0, -1).join(" · ")))
    .toEqual(["Role", "Routing", "Roster", "Your instructions", "Plugin · docs", "Skill · writing", "MCP · anvil-rs.status"]);
  fireEvent.input(dialog.getByLabelText("Context window (tokens)"), { target: { value: "8192" } });
  expect(dialog.getByText("85 B · 1.0%")).toBeTruthy();
  fireEvent.input(dialog.getByLabelText("Context window (tokens)"), { target: { value: "4096" } });
  const widths = Array.from(meter.children, el => parseFloat((el as HTMLElement).style.width));
  expect(widths.reduce((total, width) => total + width, 0)).toBeCloseTo(100);
  fireEvent.click(dialog.getByRole("button", { name: "Save settings" }));
  await waitFor(() => expect(savedLimits).toMatchObject({
    participation: "proactive", responseLength: "brief", cooldownSeconds: 0, askFollowUps: false,
    thinking: "high", instructions:"Use bullets.", trigger:"Product discovery", contextTokens: 4096, workTools: ["plugin:docs", "skill:writing", "mcp:anvil-rs.status"],
  }));
  expect(savedLimits).not.toHaveProperty("maxTokens");
  expect(savedLimits).not.toHaveProperty("onLimit");
  for (const key of ["role", "routing", "roster"]) expect(savedLimits).not.toHaveProperty(key);
  fireEvent.click(toggle);
  await waitFor(() => expect(screen.getByTestId("bot-tokens-prd-lead").textContent).toContain("200,000"));
});

it("groups specialists under their owner and sends a single broadcast with Enter", async () => {
  const [lead] = makeSampleMembers();
  const coordinator = { ...lead, name: "coordinator", roleId: "coordinator", roleTitle: "Coordinator" };
  const artist = { ...lead, name: "motion", roleId: "specialist", roleTitle: "3D animation",
    owner: { id: "guest", username: "bob" } };
  const posted = vi.fn((body: Record<string, unknown>) => Response.json({ seq: 1, from: "alice", ...body }));
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ viewerId: "bench", agentChat: true,
      swarms: [{ id: "design", members: [coordinator, artist], posts: [] }] }),
    onMemberMutation: () => Response.json({ member: coordinator }),
    onPostMessage: posted,
  });
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  const card = await screen.findByTestId("bot-card-motion");
  expect(card.closest(".member-group")?.textContent).toContain("@bob");
  expect(card.querySelector("details")?.open).toBe(false);
  fireEvent.click(within(card).getByLabelText("Details for @motion"));
  expect(card.querySelector("details")?.open).toBe(true);
  expect(within(card).getByTestId("bot-tokens-motion").textContent).toContain("42,000");
  expect(within(card).queryByRole("button", { name: /Agent settings/ })).toBeNull();
  expect(screen.getByRole("button", { name: "Agent settings for @coordinator" })).toBeTruthy();
  const input = screen.getByLabelText("Board message") as HTMLTextAreaElement;
  fireEvent.click(screen.getByRole("button", { name: "All agents" }));
  expect(input.value).toBe("@all ");
  fireEvent.change(input, { target: { value: "@all progress?" } });
  fireEvent.keyDown(input, { key: "Enter", shiftKey: true });
  expect(posted).not.toHaveBeenCalled();
  fireEvent.keyDown(input, { key: "Enter" });
  await waitFor(() => expect(posted).toHaveBeenCalledTimes(1));
  expect(posted.mock.calls[0][0].body).toBe("@all progress?");
});

it("applies the owner's participation limit by coordinator role and shows its effect on guest agents", async () => {
  const [member] = makeSampleMembers();
  const guide = { ...member, name: "guide", roleId: "coordinator", roleTitle: "Coordinator",
    budget: { ...member.budget, guestParticipationLimit: "reserved" } };
  const guest = { ...member, name: "scout", roleId: "specialist", owner: { id: "guest", username: "bob" },
    budget: { ...member.budget, participation: "proactive" } };
  const mutate = vi.fn((body: Record<string, unknown>) =>
    Response.json(body.action === "join" ? { member: guide } : { ok: true }));
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ viewerId: "bench", agentChat: true,
      swarms: [{ id: "design", members: [guest, guide], posts: [] }] }),
    onMemberMutation: mutate,
  });
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  const card = within(await screen.findByTestId("bot-card-scout"));
  fireEvent.click(card.getByLabelText("Details for @scout"));
  expect(card.getByText("Participation · Reserved (channel limit)")).toBeTruthy();
  const limit = screen.getByLabelText(/Guest participation limit/) as HTMLSelectElement;
  expect(limit.value).toBe("reserved");
  fireEvent.change(limit, { target: { value: "balanced" } });
  await card.findByText("Participation · Balanced (channel limit)");
  expect(mutate).toHaveBeenCalledWith(expect.objectContaining({
    action: "update_budget", name: "guide", budget: { guestParticipationLimit: "balanced" },
  }));
});

it("restores a shared channel and its own draft without opening the other bench, then falls back on revocation", async () => {
  const requests: string[] = [];
  const fetchImpl: typeof fetch = async (input) => {
    const url = String(input);
    requests.push(url);
    if (url.includes("/members?")) return Response.json({ member: makeSampleMembers()[0] });
    if (url.includes("/board/events")) return new Response(createSseStream().stream, {
      headers: { "Content-Type": "text/event-stream" },
    });
    if (url.includes("/swarms/general?bench_id=sb-alice"))
      return Response.json({id: "general", agentChat:true, viewerId:"guest", policy:{ownerTokenBudgetsEnabled:true}, goal:"Design a new map", members:[],posts:[]});
    if (url.includes("/swarms?bench_id=sb-bob"))
      return Response.json({swarms:[{id:"general",members:[],posts:[]}],agentChat:true,viewerId:"bench"});
    return Response.json({});
  };
  const api = new AnvilApiClient({ fetchImpl });
  api.setCsrfToken("csrf1.valid.sig");
  const context: WorkspaceSlotContext = {
    api, session:{principal:"bob", username:"bob", role:"member", csrf_token:"", expires_at:""},
    bench:null, activeBenchId:"sb-bob",theme:"light",
    benches:{owned:[{sandbox_id:"sb-bob",owner_principal:"bob",owner_username:"bob",track:"guest",relationship:"owner",switch_path:"/",status:"running"}],
      invited:[],invites:[],channel_invites:[{invite_id:"one",sandbox_id:"sb-alice",owner_username:"alice",recipient:"bob",channel_id:"general",expires_at:"2099-01-01T00:00:00Z"}]},
    navigate:vi.fn(),selectBench:vi.fn(async()=>true),refreshBench:vi.fn(async()=>{}),notify:vi.fn(),
  };
  const open = () => render(<SwarmBoard context={context} fetchImpl={fetchImpl}/>);
  const first = open();
  const typeDraft = (text:string, category:string) => {
    fireEvent.change(screen.getByLabelText("Board message"), {target:{value:text}});
    fireEvent.change(screen.getByLabelText("Post category"), {target:{value:category}});
  };
  await screen.findByText("#general");
  fireEvent.click(screen.getByRole("button",{name:"Invite"}));
  expect(screen.getByLabelText("Registered username")).toBeTruthy();
  fireEvent.click(within(screen.getByRole("dialog",{name:"Invite to channel"})).getByText("Close"));
  typeDraft("My channel", "brief");
  const switcher = screen.getByLabelText("Switch bench or shared channel");
  fireEvent.change(switcher, {target:{value:"channel:one"}});
  await screen.findByText("#general");
  await waitFor(()=>expect(requests.some(url=>url.includes("/general/board/events?bench_id=sb-alice"))).toBe(true));
  expect(screen.getByRole("heading", { name: /@alice.*bench.*#general/ })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Return to my channels" }).textContent).toContain("←");
  expect(requests.filter(url=>url.includes("bench_id=sb-alice")).every(url=>url.includes("/swarms/general"))).toBe(true);
  expect(screen.queryByRole("button",{name:"Invite"})).toBeNull();
  expect(screen.queryByLabelText(/Limit tokens for my local agents/)).toBeNull();
  const text = "@lead\n\nShared decision  ";
  typeDraft(text, "decision");
  first.unmount();
  requests.length = 0;
  const restored = open();
  await waitFor(() => expect((screen.getByLabelText("Board message") as HTMLTextAreaElement).value).toBe(text));
  expect((screen.getByLabelText("Post category") as HTMLSelectElement).value).toBe("decision");
  expect(requests.some(url => url.includes("/swarms/general?bench_id=sb-alice"))).toBe(true);
  expect(requests.some(url => url.includes("bench_id=sb-bob"))).toBe(false);
  expect(requests.filter(url=>url.includes("bench_id=sb-alice")).every(url=>url.includes("/swarms/general"))).toBe(true);
  restored.unmount();
  requests.length = 0;
  render(<SwarmBoard context={{...context,benches:{...context.benches!,channel_invites:[]}}} fetchImpl={fetchImpl}/>);
  await screen.findByDisplayValue("My channel");
  expect((screen.getByLabelText("Post category") as HTMLSelectElement).value).toBe("brief");
  expect(requests.some(url => url.includes("sb-alice"))).toBe(false);
});

it("brings back a thread outside the window only for replies newer than the last clear", async () => {
  const coordinator = { ...makeSampleMembers()[0], name: "coordinator", roleId: "coordinator" };
  const stream = createSseStream();
  const posts = [
    { ...makeSamplePosts()[1], seq: 1, from: "coordinator", requestId: "chat:0:coordinator:assignment" },
    { ...makeSamplePosts()[1], seq: 2, from: "alice", requestId: "other" },
  ];
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ agentChat: true, viewerId: "bench",
      swarms: [{ id: "design", members: [coordinator], posts }] }),
    onMemberMutation: () => Response.json({ member: coordinator }),
    sseHandler: () => new Response(stream.stream, { headers: { "Content-Type": "text/event-stream" } }),
  });
  render(<SwarmBoard api={api} fetchImpl={mockFetch} windowSize={1} batchWindowMs={1} />);
  await screen.findByTestId("board-post-2");
  const clear = () => {
    const input = screen.getByLabelText("Board message");
    fireEvent.change(input, { target: { value: "/clear" } });
    fireEvent.keyDown(input, { key: "Enter" });
  };
  clear();
  const reply = { ...makeSamplePosts()[1], seq: 3, requestId: "chat:1:impl-1:report" };
  stream.push("id: 3\nevent: board.post\ndata: " + JSON.stringify(reply) + "\n\n");
  expect((await screen.findByTestId("board-post-1")).hidden).toBe(false);
  clear();
  expect(screen.queryByTestId("board-post-1")).toBeNull();
  expect(screen.queryByText("Load earlier posts")).toBeNull();
});

it("folds only long coordinator replies and keeps the thread and PRD action available", async () => {
  const coordinator = { ...makeSampleMembers()[0], name: "coordinator", roleId: "coordinator" };
  const post = (seq: number, from: string, requestId: string, body: string) =>
    ({ ...makeSamplePosts()[1], seq, from, requestId, body, mentions: [] });
  const posts = [
    post(1, "alice", "request", "Context ".repeat(60)),
    post(2, "coordinator", "chat:1:coordinator:assignment", "Checking"),
    post(3, "coordinator", "chat:2:coordinator:answer:repo", "Summary\n1\n2\n3\n4\n5\n6\n7\nFull details?"),
    post(4, "coordinator", "chat:1:coordinator:direct", "Done"),
    post(5, "coordinator", "chat:4:coordinator:direct", "🟢".repeat(420) + "X"),
    post(6, "coordinator", "chat:5:coordinator:direct", "🟢".repeat(420)),
    post(7, "coordinator", "chat:6:coordinator:direct", "Summary\n1\n2\n3\n4\n5\n6\n7"),
  ];
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ agentChat: true, channelProjects: true, viewerId: "bench",
      swarms: [{ id: "design", members: [coordinator], posts }] }),
    onMemberMutation: () => Response.json({ member: coordinator }),
  });
  vi.spyOn(api, "channelProject").mockResolvedValue({ projects: [] });
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  const reply = await screen.findByTestId("board-post-3");
  expect(screen.getAllByRole("button", { name: "Show more" })).toHaveLength(2);
  expect(screen.getByTestId("board-post-5").textContent).toContain("🟢".repeat(420) + "…");
  for (const seq of [1, 6, 7]) {
    expect(within(screen.getByTestId("board-post-" + seq)).queryByRole("button", { name: "Show more" })).toBeNull();
  }
  expect(await within(reply).findByRole("button", { name: "Answer questions" })).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Board message"), { target: { value: "/" } });
  expect(within(screen.getByRole("listbox", { name: "Slash commands" })).getByText("/prd")).toBeTruthy();
  expect(reply.textContent).not.toContain("Full details");
  expect(reply.querySelector("summary")).toBeTruthy();
  expect(within(reply).getByRole("button", { name: "Create or open PRD from #3" })).toBeTruthy();
  fireEvent.click(within(reply).getByRole("button", { name: "Show more" }));
  expect(reply.textContent).toContain("Full details");
  fireEvent.click(within(reply).getByRole("button", { name: "Show less" }));
  expect(reply.textContent).not.toContain("Full details");
});

it("threads both reports and worker progress without swallowing direct answers", () => {
  const members = new Map(makeSampleMembers().map(member => [member.name, member]));
  const post = (seq: number, from: string, requestId: string): BoardPost =>
    ({ ...makeSamplePosts()[0], seq, from, requestId, body: String(seq) });
  const posts = [
    post(2, "coordinator", "chat:1:coordinator:assignment"),
    post(3, "prd-lead", "chat:2:prd-lead:report"),
    post(4, "prd-lead", "chat:1:prd-lead:direct"),
    post(5, "impl-1", "chat:2:impl-1:report"),
    post(6, "coordinator", "chat:5:coordinator:answer"),
    post(7, "coordinator", "chat:6:coordinator:run:abc"),
    post(8, "system", "chat:7:T001:progress:def"),
    post(9, "coordinator", "chat:7:coordinator:outcome"),
  ];
  const timeline = channelTimeline(posts, members);
  expect(timeline.map(item => item.seq)).toEqual([4, 6, 9]);
  expect(timeline[1].thread?.map(item => item.seq)).toEqual([2, 3, 5]);
  expect(timeline[2].thread?.map(item => item.seq)).toEqual([7, 8]);
});

const formattedReport = "## Six shots\n\n`# raw`\n\n```md\n**literal**\n```";

function expectFormattedReport(container: HTMLElement) {
  expect(within(container).getByRole("heading", { name: "Six shots" })).toBeTruthy();
  expect(container.querySelector("p code")?.textContent).toBe("# raw");
  expect(container.querySelector("pre code")?.textContent).toBe("**literal**");
}

it.each([false, true])("opens the same worker profile from chat, mentions, threads, tasks and members (archived=%s)", async (archived) => {
  const [lead, implementer] = makeSampleMembers();
  const coordinator = { ...lead, name: "coordinator", roleId: "coordinator" };
  const worker = { ...implementer, name: "d3-t1-abcd", roleTitle: "Dynamic · Storyboard Supervisor",
    conversation: "project:plan-3:storyboard-sup", archived };
  const post = (seq: number, from: string, requestId: string, body: string) =>
    ({ ...makeSamplePosts()[1], seq, from, requestId, body, mentions: [] });
  const posts = [
    post(1, "alice", "request", "Please ask @" + worker.name),
    post(2, "coordinator", "chat:1:coordinator:assignment", "Plan the shots"),
    post(3, worker.name, "chat:2:" + worker.name + ":report", formattedReport),
    post(4, "coordinator", "chat:3:coordinator:answer", "Plan ready"),
    post(5, worker.name, "chat:1:" + worker.name + ":direct", "Timing confirmed"),
  ];
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ agentChat: true, channelProjects: true, viewerId: "bench",
      swarms: [{ id: "design", members: [coordinator, worker], posts }] }),
    onMemberMutation: () => Response.json({ member: coordinator }),
  });
  vi.spyOn(api, "channelProject").mockResolvedValue({
    projects: [{ source: 3, title: "Launch", status: "complete", revision: 1, tasks: [
      { id: "T001", title: "Storyboard", status: "done", wave: 1, agent: worker.name,
        role: "Storyboard Supervisor", dependencies: [], changedFiles: ["shots.md"] },
    ] }],
  });
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  const answer = await screen.findByTestId("board-post-4");
  const thread = answer.querySelector("details")!;
  expect(thread.open).toBe(false);
  expect(screen.queryByTestId("board-post-3")).toBeNull();
  fireEvent.click(within(answer).getByText(/Agent thread/));
  expect(thread.open).toBe(true);
  expectFormattedReport(thread);

  async function checkProfile(button: HTMLElement) {
    expect(button.textContent).toContain("Storyboard Supervisor");
    fireEvent.click(button);
    const profile = within(screen.getByRole("dialog", { name: "Agent profile" }));
    expect(profile.getByRole("heading", { name: "Storyboard Supervisor" })).toBeTruthy();
    await profile.findByText("T001 · Storyboard");
    fireEvent.click(profile.getByText("Chat"));
    expectFormattedReport(screen.getByRole("dialog", { name: "Agent profile" }));
    fireEvent.click(profile.getByText("Files"));
    expect(profile.getByText("shots.md")).toBeTruthy();
    fireEvent.click(profile.getByRole("button", { name: "Close profile" }));
  }
  const workerButton = { name: "Storyboard Supervisor" };
  await checkProfile(within(thread).getByRole("button", workerButton));
  await checkProfile(within(screen.getByTestId("board-post-1")).getByRole("button", workerButton));
  await checkProfile(within(screen.getByTestId("board-post-5")).getByRole("button", workerButton));
  fireEvent.click(screen.getByRole("button", { name: "Projects" }));
  await checkProfile(await within(screen.getByLabelText("Channel project")).findByRole("button", workerButton));
  fireEvent.click(screen.getByRole("button", { name: /^Members/ }));
  if (archived) fireEvent.click(screen.getByRole("button", { name: /Archived agents/ }));
  const row = screen.getByTestId((archived ? "archived-bot-" : "bot-card-") + worker.name);
  expect(within(row).getByText("Dynamic · @" + worker.name)).toBeTruthy();
  await checkProfile(within(row).getByRole("button", { name: "View profile of Storyboard Supervisor" }));
});

it("omits fenced code and unsupported interviews from inline questions", () => {
  expect(chatQuestions("Reads `value?.count` from /api?limit=10.\n```ts\nconst n = ok ? x : y;\n```\n1. **Who?**")).toEqual(["Who?"]);
  expect(chatQuestions("_Which duration?_\nBoth?!")).toEqual(["_Which duration?_", "Both?!"]);
  expect(chatQuestions("How?\n".repeat(7))).toEqual([]);
  expect(chatQuestions("a".repeat(480) + "?")).toEqual([]);
});

it.each([false, true])("reviews inline decisions before a single explicit submission (draft=%s)", async saved => {
  const coordinator = { ...makeSampleMembers()[0], name: "coordinator", roleId: "coordinator" };
  const question = "Which format?";
  const post = { ...makeSamplePosts()[1], from: coordinator.name, seq: 2, requestId: "chat:1:coordinator:direct",
    kind: "message", body: saved ? "Ready?" : "1. Which format?\n2. Which channels?", mentions: [] };
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ agentChat:true, channelProjects:true, viewerId:"bench",
      swarms:[{id:"design", members:[coordinator], posts:[post]}] }),
    onMemberMutation: () => Response.json({ member:coordinator }),
  });
  const target = saved ? {source:2, digest:"plan", revision:2} : {source:2};
  const questions = [question, "Which channels?"];
  const project = { ...target, status:"draft", questions, tasks:[] };
  const actions = vi.spyOn(api, "channelProject").mockResolvedValue({projects:saved ? [project] : []});
  render(<SwarmBoard api={api} fetchImpl={mockFetch} />);
  const reply = within(await screen.findByTestId("board-post-2"));
  const button = await reply.findByRole("button", {name:saved ? "Answer 2 questions" : "Answer questions"});
  const formats = {question, choices:["Text","PDF"], multiple:false, recommended:1, reason:"Easy to edit"};
  const channels = {question:questions[1], choices:["Web","Email"], multiple:true};
  actions.mockClear().mockResolvedValueOnce([formats, saved ? {...channels, choices:[]} : channels]);
  fireEvent.click(button);
  expect(reply.getByRole("textbox")).toBeTruthy();
  await reply.findByRole("radio",{name:/Text Recommended/});
  const next = reply.getByRole("button", {name:"Next"});
  expect(actions).toHaveBeenCalledWith("design", {action:"question-options", ...target});
  expect(next.hasAttribute("disabled")).toBe(true);
  fireEvent.click(reply.getByRole("radio",{name:/Text Recommended/}));
  fireEvent.click(next);
  if (saved) {
    actions.mockResolvedValueOnce([{...formats, choices:["Other","Video"]}, channels]);
    fireEvent.click(reply.getByText("Retry suggestions"));
    await reply.findByRole("checkbox",{name:"Email"});
  }
  for (const name of ["Web","Email"]) fireEvent.click(reply.getByRole("checkbox",{name}));
  fireEvent.click(reply.getByText("Hide questions"));
  expect(reply.queryByRole("checkbox")).toBeNull();
  fireEvent.click(reply.getByText("Resume answers"));
  for (const name of ["Web", "Email"]) expect(reply.getByRole("checkbox", { name, checked: true })).toBeTruthy();
  fireEvent.click(reply.getByText("Back"));
  expect((reply.getByRole("radio",{name:/Text Recommended/}) as HTMLInputElement).checked).toBe(true);
  fireEvent.change(reply.getByRole("textbox"), {target:{value:"Plain text"}});
  fireEvent.click(reply.getByText("Next"));
  fireEvent.click(reply.getByText("Review answers"));
  expect(reply.getByText("Plain text")).toBeTruthy();
  expect(reply.getByText("Web, Email")).toBeTruthy();
  expect(actions).toHaveBeenCalledTimes(saved ? 2 : 1);
  const submit = reply.getByText(saved ? "Save answers" : "Send answers");
  actions.mockRejectedValueOnce(new Error());
  fireEvent.click(submit);
  await reply.findByRole("alert");
  expect(actions).toHaveBeenLastCalledWith("design", {action:saved ? "answer" : "reply-questions", ...target,
    answers:["Plain text","Web, Email"]});
  actions.mockResolvedValueOnce(saved ? {projects:[]} : {...post, from:"alice", seq:3, requestId:"chat:2:owner:answers"});
  fireEvent.click(submit);
  await waitFor(() => expect(reply.queryByText("Review answers")).toBeNull());
  expect(actions.mock.calls.filter(([,body]) => body)).toHaveLength(saved ? 4 : 3);
});

it("keeps channel projects usable without offering an unavailable Bench state socket", async () => {
  const coordinator = makeSampleMembers()[0];
  const { api, mockFetch } = createApiAndFetchFixture({
    swarmsResponse: () => Response.json({ agentChat: true, channelProjects: true, viewerId: "bench",
      swarms: [{ id: "design", members: [coordinator], posts: [] }] }),
    onMemberMutation: () => Response.json({ member: coordinator }),
  });
  const state = vi.spyOn(api, "listStatePrds");
  const projects = vi.spyOn(api, "channelProject").mockResolvedValue({ projects: [] });
  const bench = {runtime: {ui: {capabilities: {state_unavailable: true}}}} as WorkspaceSlotContext["bench"];
  render(<SwarmBoard api={api} bench={bench} fetchImpl={mockFetch} />);
  fireEvent.click(await screen.findByRole("button", { name: "Projects" }));
  await waitFor(() => expect(projects).toHaveBeenCalled());
  expect(screen.queryByRole("button", { name: "Bench" })).toBeNull();
  expect(state).not.toHaveBeenCalled();
});
