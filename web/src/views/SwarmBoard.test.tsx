import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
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
import { SwarmBoard, type BoardPost, type SwarmMember } from "./SwarmBoard";

afterEach(() => {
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

    if (url.endsWith("/me/swarms") && method === "GET") {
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

    // Filter with 4 primary tabs + More popover
    fireEvent.click(screen.getByRole("tab", { name: /^Budget/i }));
    expect(screen.getByTestId("board-post-5")).toBeTruthy();
    expect(screen.queryByTestId("board-post-1")).toBeNull();

    // Open More popover and choose Decisions
    fireEvent.click(screen.getByRole("button", { name: /More/i }));
    fireEvent.click(screen.getByRole("menuitemradio", { name: /Decisions/i }));
    expect(screen.getByTestId("board-post-3")).toBeTruthy();
    expect(screen.queryByTestId("board-post-5")).toBeNull();

    // Check zero-archived bots empty state inside disclosure
    fireEvent.click(screen.getByRole("button", { name: /Archived agents \(0\)/i }));
    expect(screen.getByTestId("archived-empty")).toBeTruthy();

    // Clean abort on unmount
    expect(capturedSignal?.aborted).toBe(false);
    unmount();
    expect(capturedSignal?.aborted).toBe(true);
  });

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
      'Please review @verifier <script>window.__xss=1</script><img src=x onerror="alert(1)">';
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

    // + Hire role modal defaults to maxTokens 200000 and submits schema-valid hire
    fireEvent.click(screen.getByRole("button", { name: "+ Hire role" }));
    const hireDialog = screen.getByTestId("hire-dialog");
    expect(hireDialog.hasAttribute("open")).toBe(true);
    const maxTokensInput = within(hireDialog).getByLabelText(
      "Max tokens"
    ) as HTMLInputElement;
    expect(maxTokensInput.value).toBe("200000");

    fireEvent.change(within(hireDialog).getByLabelText("Bot handle"), {
      target: { value: "impl-2" },
    });
    fireEvent.change(within(hireDialog).getByLabelText("On token limit"), {
      target: { value: "fallback-local" },
    });
    fireEvent.click(within(hireDialog).getByRole("button", { name: "Hire bot" }));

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
