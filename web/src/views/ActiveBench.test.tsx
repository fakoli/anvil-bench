import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  AnvilApiClient,
  type BenchEvent,
  type BenchResponse,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import {
  ActiveBench,
  DEFAULT_RUNTIME_ORIGIN,
  PROVISIONING_STAGES,
  createFetchBenchEventStream,
  parseInboundBridgeMessage,
  validateEmbedUrl,
  type BenchEventStreamHandlers,
  type BenchEventsStreamFactory,
} from "./ActiveBench";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function makeBench(overrides: Partial<BenchResponse> = {}): BenchResponse {
  return {
    principal: "human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    username: "alice",
    role: "member",
    track: "guest",
    sandbox_id: "alice",
    status: "ready",
    open_url: "https://bench.example.test/#active",
    storage: {
      used_bytes: 1_503_238_554,
      limit_bytes: 17_179_869_184,
      used_inodes: 42_180,
      limit_inodes: 524_288,
    },
    runtime: {
      adapter: "hermes",
      version: "2.0.0",
      image_current: true,
      toolchains: ["go", "rust", "node"],
      ui: {
        adapter: "hermes",
        display_name: "Hermes Runtime",
        version: "2.0.0",
        embed_url: "https://bench.example.test/_runtime/",
        capabilities: {
          embedded_viewport: true,
          deep_link_conversation: true,
          native_swarm_board: true,
          guest_invites: true,
          theme_sync: true,
        },
      },
    },
    capabilities: {
      inference_attached: true,
      memory_enrolled: true,
      internet_egress: true,
    },
    ...overrides,
  };
}

function makeContext(
  overrides: Partial<WorkspaceSlotContext> = {}
): WorkspaceSlotContext {
  return {
    api: new AnvilApiClient(),
    session: {
      principal:
        "human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      username: "alice",
      role: "member",
      csrf_token: "csrf-test-token",
      expires_at: "2026-12-27T00:00:00Z",
    },
    bench: makeBench(),
    benches: null,
    activeBenchId: "alice",
    theme: "light",
    navigate: vi.fn(),
    selectBench: vi.fn().mockResolvedValue(true),
    refreshBench: vi.fn().mockResolvedValue(undefined),
    notify: vi.fn(),
    ...overrides,
  };
}

describe("validateEmbedUrl strict single-origin /_runtime/ validation", () => {
  it("accepts exact allowed HTTPS single-origin /_runtime/ URL", () => {
    const res = validateEmbedUrl("https://bench.example.test/_runtime/session/1");
    expect(res).toEqual({
      valid: true,
      url: "https://bench.example.test/_runtime/session/1",
      origin: DEFAULT_RUNTIME_ORIGIN,
    });
  });

  it("rejects http://, javascript:, wildcards, userinfo, cross-origin, and non-/_runtime/ paths", () => {
    const unsafeUrls = [
      "http://bench.example.test/_runtime/",
      "javascript:alert(1)",
      "https://*.bench.example.test/_runtime/",
      "https://alice:secret@bench.example.test/_runtime/",
      "https://runtime.bench.example.test/_runtime/",
      "https://evil.example.test/_runtime/",
      "https://bench.example.test/",
      "https://bench.example.test/api/v1/me/bench",
      "https://bench.example.test/_runtime/../admin",
      "https://bench.example.test/_runtime-evil/",
      "data:text/html,<h1>x</h1>",
      "",
    ];

    for (const url of unsafeUrls) {
      const result = validateEmbedUrl(url);
      expect(result.valid, `expected ${url} to be rejected`).toBe(false);
    }
  });

  it("fails closed when caller passes empty or all-invalid allowlist (F1)", () => {
    expect(validateEmbedUrl("https://bench.example.test/_runtime/", []).valid).toBe(
      false
    );
    expect(
      validateEmbedUrl("https://bench.example.test/_runtime/", [
        "http://bench.example.test",
        "https://*.bench.example.test",
      ]).valid
    ).toBe(false);
  });
});

describe("ActiveBench live 6-step SSE provisioning", () => {
  it("advances all 6 stages live and transitions smoothly to ready viewport without reload", () => {
    let activeHandlers: BenchEventStreamHandlers | null = null;
    const closeSpy = vi.fn();
    const factory: BenchEventsStreamFactory = vi.fn(({ handlers }) => {
      activeHandlers = handlers;
      handlers.onOpen?.();
      return { close: closeSpy };
    });

    const refreshBench = vi.fn().mockResolvedValue(undefined);
    const context = makeContext({
      bench: makeBench({ status: "provisioning", provisioning_stage: "allocating_sandbox" }),
      refreshBench,
    });

    render(<ActiveBench context={context} sseFactory={factory} />);

    expect(factory).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("provisioning-steps").children).toHaveLength(6);
    expect(screen.queryByTitle(/runtime viewport/i)).toBeNull();

    // Advance steps 1 through 5
    for (let i = 0; i < 5; i++) {
      const stage = PROVISIONING_STAGES[i];
      const evt: BenchEvent = {
        event: "provisioning_progress",
        sandbox_id: "alice",
        stage: stage.stage,
        step: stage.step,
        total_steps: 6,
        message: `Live message for step ${stage.step}`,
      };
      act(() => {
        activeHandlers?.onEvent(evt, `evt-${stage.step}`);
      });
      expect(screen.getByText(`Live message for step ${stage.step}`)).toBeTruthy();
    }

    // Still provisioning until step 6 / ready
    expect(screen.queryByTitle(/runtime viewport/i)).toBeNull();

    // Emit terminal step 6 (ready)
    act(() => {
      activeHandlers?.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "ready",
          step: 6,
          total_steps: 6,
          message: "Bench ready",
        },
        "evt-6"
      );
    });

    // Smoothly transitioned to embedded iframe without reload + triggered refreshBench
    const iframe = screen.getByTitle("Hermes Runtime runtime viewport") as HTMLIFrameElement;
    expect(iframe).toBeTruthy();
    expect(iframe.src).toBe("https://bench.example.test/_runtime/");
    expect(iframe.getAttribute("data-anvil-runtime")).toBe("true");
    expect(iframe.getAttribute("sandbox")).toContain("allow-modals");
    expect(iframe.getAttribute("sandbox")).toContain("allow-popups-to-escape-sandbox");
    expect(iframe.getAttribute("sandbox")).not.toContain("allow-top-navigation");
    expect(refreshBench).toHaveBeenCalledTimes(1);
    expect(closeSpy).toHaveBeenCalled();
  });

  it("reconnects with capped exponential backoff, forwards Last-Event-ID, and supports Back to Benches", () => {
    vi.useFakeTimers();

    const calls: Array<{ lastEventId: string | null; handlers: BenchEventStreamHandlers }> = [];
    const closeSpy = vi.fn();
    const factory: BenchEventsStreamFactory = vi.fn(({ lastEventId, handlers }) => {
      calls.push({ lastEventId, handlers });
      return { close: closeSpy };
    });

    const navigate = vi.fn();
    const context = makeContext({
      bench: makeBench({ status: "cold" }),
      navigate,
    });

    const { unmount } = render(
      <ActiveBench
        context={context}
        sseFactory={factory}
        reconnectBaseMs={1000}
        reconnectMaxMs={4000}
      />
    );

    expect(calls).toHaveLength(1);
    expect(calls[0].lastEventId).toBeNull();

    // Receive step 2 with event id "evt-2"
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "creating_volume",
          step: 2,
          total_steps: 6,
          message: "Formatting 16 GiB ext4 volume",
        },
        "evt-2"
      );
    });

    // Disconnect #1 -> backoff 1000ms
    act(() => {
      calls[0].handlers.onError(new Error("Stream dropped"));
    });
    expect(screen.getByRole("alert").textContent).toContain("Stream dropped");
    expect(calls).toHaveLength(1);

    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(calls).toHaveLength(2);
    expect(calls[1].lastEventId).toBe("evt-2");

    // Disconnect #2 -> backoff 2000ms
    act(() => {
      calls[1].handlers.onError(new Error("Stream dropped again"));
    });
    act(() => {
      vi.advanceTimersByTime(1999);
    });
    expect(calls).toHaveLength(2);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(calls).toHaveLength(3);
    expect(calls[2].lastEventId).toBe("evt-2");

    // Manual Retry connection button reconnects immediately
    fireEvent.click(screen.getByRole("button", { name: "Retry connection" }));
    expect(calls).toHaveLength(4);
    expect(calls[3].lastEventId).toBe("evt-2");

    // Back to Benches navigates to "benches"
    fireEvent.click(screen.getByRole("button", { name: "Back to Benches" }));
    expect(navigate).toHaveBeenCalledWith("benches");

    // Clean close on unmount
    unmount();
    expect(closeSpy).toHaveBeenCalled();
  });

  it("parses real fetch SSE frames with Last-Event-ID header", async () => {
    const ssePayload = [
      ": keepalive",
      "",
      "id: evt-4",
      "event: provisioning_progress",
      'data: {"event":"provisioning_progress","sandbox_id":"alice","stage":"attaching_capabilities","step":4,"total_steps":6,"message":"Attaching policy"}',
      "",
      "",
    ].join("\n");

    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(ssePayload));
        controller.close();
      },
    });

    const fetchMock = vi.fn().mockResolvedValue(
      new Response(stream, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      })
    );

    const events: Array<{ evt: BenchEvent; id?: string }> = [];
    const errors: Error[] = [];
    const controller = new AbortController();

    const factory = createFetchBenchEventStream(fetchMock as unknown as typeof fetch);
    const sub = factory({
      url: "/api/v1/me/bench/events",
      lastEventId: "evt-3",
      signal: controller.signal,
      handlers: {
        onEvent: (evt, id) => events.push({ evt, id }),
        onError: (err) => errors.push(err),
      },
    });

    await vi.waitFor(() => {
      expect(events).toHaveLength(1);
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Headers;
    expect(headers.get("Last-Event-ID")).toBe("evt-3");
    expect(headers.get("Accept")).toBe("text/event-stream");
    expect(events[0].id).toBe("evt-4");
    expect(events[0].evt.stage).toBe("attaching_capabilities");
    expect(events[0].evt.step).toBe(4);
    expect(errors).toHaveLength(1);
    sub.close();
  });

  it("preserves SSE event: header when JSON payload omits event field (F2)", async () => {
    const ssePayload = [
      "id: evt-err-1",
      "event: provisioning_error",
      'data: {"sandbox_id":"alice","stage":"starting_sandbox","step":5,"total_steps":6,"message":"Container exited"}',
      "",
      "",
    ].join("\n");

    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(ssePayload));
        controller.close();
      },
    });

    const fetchMock = vi.fn().mockResolvedValue(
      new Response(stream, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      })
    );

    const events: BenchEvent[] = [];
    const controller = new AbortController();
    const factory = createFetchBenchEventStream(fetchMock as unknown as typeof fetch);
    const sub = factory({
      url: "/api/v1/me/bench/events",
      lastEventId: null,
      signal: controller.signal,
      handlers: {
        onEvent: (evt) => events.push(evt),
        onError: () => {},
      },
    });

    await vi.waitFor(() => {
      expect(events).toHaveLength(1);
    });
    expect(events[0].event).toBe("provisioning_error");
    expect(events[0].message).toBe("Container exited");
    sub.close();
  });

  it("keeps exponential backoff across HTTP-200 early EOF when onOpen fires without events (F5)", () => {
    vi.useFakeTimers();

    const calls: Array<{ handlers: BenchEventStreamHandlers }> = [];
    const factory: BenchEventsStreamFactory = vi.fn(({ handlers }) => {
      calls.push({ handlers });
      return { close: vi.fn() };
    });

    const context = makeContext({
      bench: makeBench({ status: "cold" }),
    });

    render(
      <ActiveBench
        context={context}
        sseFactory={factory}
        reconnectBaseMs={1000}
        reconnectMaxMs={4000}
      />
    );

    expect(calls).toHaveLength(1);

    // Attempt 0: onOpen then immediate EOF -> 1000ms backoff
    act(() => {
      calls[0].handlers.onOpen?.();
      calls[0].handlers.onError(new Error("Early EOF"));
    });
    act(() => {
      vi.advanceTimersByTime(999);
    });
    expect(calls).toHaveLength(1);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(calls).toHaveLength(2);

    // Attempt 1: onOpen then immediate EOF -> 2000ms backoff (not reset to 1000ms)
    act(() => {
      calls[1].handlers.onOpen?.();
      calls[1].handlers.onError(new Error("Early EOF"));
    });
    act(() => {
      vi.advanceTimersByTime(1999);
    });
    expect(calls).toHaveLength(2);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(calls).toHaveLength(3);

    // Attempt 2: onOpen then immediate EOF -> 4000ms backoff (capped)
    act(() => {
      calls[2].handlers.onOpen?.();
      calls[2].handlers.onError(new Error("Early EOF"));
    });
    act(() => {
      vi.advanceTimersByTime(3999);
    });
    expect(calls).toHaveLength(3);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(calls).toHaveLength(4);
  });

  it("ignores empty/mismatched sandbox_id and malformed total_steps <= 0 SSE events, and keeps live SSE across same-sandbox prop refresh (F3, F6, F12, F13)", () => {
    vi.useFakeTimers();
    const calls: Array<{ lastEventId: string | null; handlers: BenchEventStreamHandlers }> = [];
    const factory: BenchEventsStreamFactory = vi.fn(({ lastEventId, handlers }) => {
      calls.push({ lastEventId, handlers });
      return { close: vi.fn() };
    });

    const sharedApi = new AnvilApiClient();
    const sharedRefresh = vi.fn().mockResolvedValue(undefined);
    const context = makeContext({
      api: sharedApi,
      refreshBench: sharedRefresh,
      bench: makeBench({ status: "provisioning", provisioning_stage: "allocating_sandbox" }),
    });

    const { rerender } = render(
      <ActiveBench context={context} sseFactory={factory} reconnectBaseMs={1000} />
    );

    // Receive valid step 2 for alice
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "creating_volume",
          step: 2,
          total_steps: 6,
          message: "Volume ready for alice",
        },
        "evt-2"
      );
    });
    expect(screen.getByText("Volume ready for alice")).toBeTruthy();

    // Empty/omitted sandbox_id must fail closed (F12)
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "",
          stage: "ready",
          step: 6,
          total_steps: 6,
          message: "Empty sandbox ready",
        },
        "evt-empty"
      );
    });
    expect(screen.queryByTitle(/runtime viewport/i)).toBeNull();

    // Mismatched sandbox_id "bob" with stage "ready" must be ignored
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "bob",
          stage: "ready",
          step: 6,
          total_steps: 6,
          message: "Bob ready",
        },
        "evt-bob"
      );
    });
    expect(screen.queryByTitle(/runtime viewport/i)).toBeNull();

    // Malformed total_steps: 0 must NOT falsely complete provisioning
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "allocating_sandbox",
          step: 1,
          total_steps: 0,
          message: "Malformed total_steps",
        },
        "evt-bad"
      );
    });
    expect(screen.queryByTitle(/runtime viewport/i)).toBeNull();

    // Same-sandbox prop refresh updating provisioning_stage must keep the live SSE stream open
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({
            status: "provisioning",
            provisioning_stage: "mounting_toolchains",
          }),
        })}
        sseFactory={factory}
        reconnectBaseMs={1000}
      />
    );
    expect(calls).toHaveLength(1);
    expect(screen.getByText("Volume ready for alice")).toBeTruthy();

    // Trigger error on active connection calls[0] and verify timer-driven reconnect (F13)
    act(() => {
      calls[0].handlers.onError(new Error("Drop"));
    });
    expect(calls).toHaveLength(1);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(calls).toHaveLength(2);
    expect(calls[1].lastEventId).toBe("evt-2");
  });

  it("re-enters 6-step SSE provisioning when same sandbox transitions ready -> upgrading after prior SSE ready (F10)", () => {
    const calls: Array<{ handlers: BenchEventStreamHandlers }> = [];
    const factory: BenchEventsStreamFactory = vi.fn(({ handlers }) => {
      calls.push({ handlers });
      return { close: vi.fn() };
    });

    const sharedApi = new AnvilApiClient();
    const sharedRefresh = vi.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "provisioning" }),
        })}
        sseFactory={factory}
      />
    );
    expect(calls).toHaveLength(1);

    // Complete initial provisioning via SSE
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "ready",
          step: 6,
          total_steps: 6,
          message: "Bench ready",
        },
        "evt-6"
      );
    });
    expect(screen.getByTitle("Hermes Runtime runtime viewport")).toBeTruthy();

    // Backend status catches up to "ready"
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "ready" }),
        })}
        sseFactory={factory}
      />
    );
    expect(screen.getByTitle("Hermes Runtime runtime viewport")).toBeTruthy();

    // Later same-sandbox upgrade cycle transitions status back to "upgrading"
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({
            status: "upgrading",
            provisioning_stage: "mounting_toolchains",
          }),
        })}
        sseFactory={factory}
      />
    );

    expect(screen.queryByTitle("Hermes Runtime runtime viewport")).toBeNull();
    expect(screen.getByText("Upgrading your bench runtime")).toBeTruthy();
    expect(calls).toHaveLength(2);
  });

  it("clears localReady and reconnects SSE when status jumps directly to upgrading/error without an intervening ready snapshot (r3 F1)", () => {
    const calls: Array<{ handlers: BenchEventStreamHandlers }> = [];
    const factory: BenchEventsStreamFactory = vi.fn(({ handlers }) => {
      calls.push({ handlers });
      return { close: vi.fn() };
    });

    const sharedApi = new AnvilApiClient();
    const sharedRefresh = vi.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "provisioning" }),
        })}
        sseFactory={factory}
      />
    );
    expect(calls).toHaveLength(1);

    // SSE marks localReady = true while bench.status is still "provisioning"
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "ready",
          step: 6,
          total_steps: 6,
          message: "Bench ready",
        },
        "evt-6"
      );
    });
    expect(screen.getByTitle("Hermes Runtime runtime viewport")).toBeTruthy();

    // Backend status jumps directly to "upgrading" (no intervening "ready" snapshot)
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({
            status: "upgrading",
            provisioning_stage: "allocating_sandbox",
          }),
        })}
        sseFactory={factory}
      />
    );

    expect(screen.queryByTitle("Hermes Runtime runtime viewport")).toBeNull();
    expect(screen.getByText("Upgrading your bench runtime")).toBeTruthy();
    expect(calls).toHaveLength(2);
  });

  it("synchronously invalidates localReady on direct provisioning -> upgrading with pending deep-link so outgoing iframe receives zero bridge calls (r4 F1)", () => {
    const calls: Array<{ handlers: BenchEventStreamHandlers }> = [];
    const factory: BenchEventsStreamFactory = vi.fn(({ handlers }) => {
      calls.push({ handlers });
      return { close: vi.fn() };
    });

    const sharedApi = new AnvilApiClient();
    const sharedRefresh = vi.fn().mockResolvedValue(undefined);
    const onOpenConversation = vi.fn();

    const { rerender } = render(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "provisioning" }),
        })}
        sseFactory={factory}
        onOpenConversation={onOpenConversation}
      />
    );

    // SSE completes -> localReady bound to { sandboxId: "alice", status: "provisioning" }
    act(() => {
      calls[0].handlers.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "alice",
          stage: "ready",
          step: 6,
          total_steps: 6,
          message: "Bench ready",
        },
        "evt-6"
      );
    });

    const iframe = screen.getByTitle("Hermes Runtime runtime viewport") as HTMLIFrameElement;
    const postMessageSpy = vi.fn();
    const mockWindow = { postMessage: postMessageSpy } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", {
      value: mockWindow,
      configurable: true,
    });

    // Complete runtime:ready handshake on the locally-ready iframe
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "hermes",
              version: "2.0.0",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });
    postMessageSpy.mockClear();

    // Direct transition provisioning -> upgrading in the SAME render as a new pendingConversationKey & pendingWorktree
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({
            status: "upgrading",
            provisioning_stage: "allocating_sandbox",
          }),
        })}
        sseFactory={factory}
        onOpenConversation={onOpenConversation}
        pendingConversationKey="conv-should-not-fire"
        pendingWorktree={{ path: "web/src/views", branch: "agent/t503" }}
      />
    );

    // Outgoing iframe must have unmounted immediately with ZERO deep-link calls
    expect(screen.queryByTitle("Hermes Runtime runtime viewport")).toBeNull();
    expect(postMessageSpy).not.toHaveBeenCalled();
    expect(onOpenConversation).not.toHaveBeenCalled();
    expect(calls).toHaveLength(2);
  });
});

describe("ActiveBench dynamic adapter name and origin-pinned postMessage bridge", () => {
  it("never hardcodes Pi Roam in ActiveBench source and updates dynamically from bench + bridge", () => {
    const source = readFileSync(
      resolve(__dirname, "ActiveBench.tsx"),
      "utf-8"
    );
    expect(source).not.toMatch(/Pi Roam/i);

    const context = makeContext({
      bench: makeBench({
        runtime: {
          adapter: "custom-agent",
          version: "3.4.0",
          image_current: true,
          toolchains: ["rust"],
          ui: {
            adapter: "custom-agent",
            display_name: "Atelier Agent",
            version: "3.4.0",
            embed_url: "https://bench.example.test/_runtime/",
            capabilities: {
              embedded_viewport: true,
              deep_link_conversation: true,
              native_swarm_board: true,
              guest_invites: true,
              theme_sync: true,
            },
          },
        },
      }),
    });

    const { rerender } = render(<ActiveBench context={context} />);
    expect(screen.getByTestId("tb-runtime-adapter").textContent).toContain(
      "Atelier Agent"
    );
    expect(screen.getByTestId("tb-runtime-adapter").textContent).toContain(
      "3.4.0"
    );

    const iframe = screen.getByTitle("Atelier Agent runtime viewport") as HTMLIFrameElement;
    const mockContentWindow = { postMessage: vi.fn() } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", {
      value: mockContentWindow,
      configurable: true,
    });

    // Emit valid runtime:active-context and runtime:connection from exact origin & iframe source
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockContentWindow,
          data: {
            type: "runtime:active-context",
            payload: { title: "Swarm PR #42", conversationKey: "conv-42" },
          },
        })
      );
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockContentWindow,
          data: {
            type: "runtime:connection",
            payload: { state: "reconnecting" },
          },
        })
      );
    });

    expect(screen.getByTestId("tb-active-context").textContent).toBe("Swarm PR #42");
    expect(screen.getByTestId("tb-viewport-state").textContent).toContain(
      "Reconnecting"
    );

    // Emit runtime:ready on first adapter, then swap adapter on same sandboxId (F3)
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockContentWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "custom-agent",
              version: "3.4.1",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });
    expect(screen.getByTestId("tb-runtime-adapter").textContent).toContain("3.4.1");

    // Swap bench runtime dynamically to another adapter on the SAME sandbox_id
    const swappedContext = makeContext({
      bench: makeBench({
        runtime: {
          adapter: "hermes",
          version: "4.1.0",
          image_current: true,
          toolchains: ["go"],
          ui: {
            adapter: "hermes",
            display_name: "Hermes Next",
            version: "4.1.0",
            embed_url: "https://bench.example.test/_runtime/",
            capabilities: {
              embedded_viewport: true,
              deep_link_conversation: true,
              native_swarm_board: true,
              guest_invites: true,
              theme_sync: true,
            },
          },
        },
      }),
    });

    rerender(<ActiveBench context={swappedContext} />);
    expect(screen.getByTestId("tb-runtime-adapter").textContent).toContain(
      "Hermes Next"
    );
    expect(screen.getByTestId("tb-runtime-adapter").textContent).toContain(
      "4.1.0"
    );
    expect(screen.getByTestId("tb-runtime-adapter").textContent).not.toContain(
      "custom-agent"
    );
  });

  it("queues pendingConversationKey and pendingWorktree until runtime:ready and only calls onOpenConversation when posted (F4)", () => {
    const context = makeContext({ theme: "light" });
    const onOpenConversation = vi.fn();

    render(
      <ActiveBench
        context={context}
        onOpenConversation={onOpenConversation}
        pendingConversationKey="conv-early"
        pendingWorktree={{ path: "web/src/views", branch: "agent/t503" }}
      />
    );

    const iframe = screen.getByTitle("Hermes Runtime runtime viewport") as HTMLIFrameElement;
    const postMessageSpy = vi.fn();
    const mockContentWindow = { postMessage: postMessageSpy } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", {
      value: mockContentWindow,
      configurable: true,
    });

    // Neither open-conversation nor focus-worktree should fire before runtime:ready
    expect(onOpenConversation).not.toHaveBeenCalled();
    expect(postMessageSpy).not.toHaveBeenCalledWith(
      { type: "anvil:open-conversation", payload: { conversationKey: "conv-early" } },
      expect.anything()
    );

    // Once runtime:ready arrives, queued requests replay with exact targetOrigin
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockContentWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "hermes",
              version: "2.0.0",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });

    expect(postMessageSpy).toHaveBeenCalledWith(
      { type: "anvil:open-conversation", payload: { conversationKey: "conv-early" } },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(postMessageSpy).toHaveBeenCalledWith(
      {
        type: "anvil:focus-worktree",
        payload: { path: "web/src/views", branch: "agent/t503" },
      },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(onOpenConversation).toHaveBeenCalledWith("conv-early");
  });

  it("does not dispatch pending deep-links during adapter swap commit until new runtime:ready arrives (F11)", () => {
    const onOpenConversation = vi.fn();
    const firstContext = makeContext({
      bench: makeBench({
        runtime: {
          adapter: "adapter-a",
          version: "1.0.0",
          image_current: true,
          toolchains: [],
          ui: {
            adapter: "adapter-a",
            display_name: "Adapter A",
            version: "1.0.0",
            embed_url: "https://bench.example.test/_runtime/a",
            capabilities: {
              embedded_viewport: true,
              deep_link_conversation: true,
              native_swarm_board: true,
              guest_invites: true,
              theme_sync: true,
            },
          },
        },
      }),
    });

    const { rerender } = render(
      <ActiveBench context={firstContext} onOpenConversation={onOpenConversation} />
    );

    const firstIframe = screen.getByTitle("Adapter A runtime viewport") as HTMLIFrameElement;
    const firstPostMessage = vi.fn();
    const firstWindow = { postMessage: firstPostMessage } as unknown as Window;
    Object.defineProperty(firstIframe, "contentWindow", {
      value: firstWindow,
      configurable: true,
    });

    // Complete runtime:ready on Adapter A
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: firstWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "adapter-a",
              version: "1.0.0",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });

    // Swap to Adapter B simultaneously with a new pendingConversationKey
    const secondContext = makeContext({
      bench: makeBench({
        runtime: {
          adapter: "adapter-b",
          version: "2.0.0",
          image_current: true,
          toolchains: [],
          ui: {
            adapter: "adapter-b",
            display_name: "Adapter B",
            version: "2.0.0",
            embed_url: "https://bench.example.test/_runtime/b",
            capabilities: {
              embedded_viewport: true,
              deep_link_conversation: true,
              native_swarm_board: true,
              guest_invites: true,
              theme_sync: true,
            },
          },
        },
      }),
    });

    rerender(
      <ActiveBench
        context={secondContext}
        onOpenConversation={onOpenConversation}
        pendingConversationKey="conv-b"
      />
    );

    const secondIframe = screen.getByTitle("Adapter B runtime viewport") as HTMLIFrameElement;
    expect(secondIframe).not.toBe(firstIframe);
    expect(onOpenConversation).not.toHaveBeenCalled();

    const secondPostMessage = vi.fn();
    const secondWindow = { postMessage: secondPostMessage } as unknown as Window;
    Object.defineProperty(secondIframe, "contentWindow", {
      value: secondWindow,
      configurable: true,
    });

    // Once Adapter B emits runtime:ready, conv-b dispatches to Adapter B
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: secondWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "adapter-b",
              version: "2.0.0",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });

    expect(secondPostMessage).toHaveBeenCalledWith(
      { type: "anvil:open-conversation", payload: { conversationKey: "conv-b" } },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(onOpenConversation).toHaveBeenCalledWith("conv-b");
  });

  it("clears runtimeReadyInfo across same-sandbox ready -> upgrading -> ready cycle so pending deep-links wait for fresh handshake (r3 F2)", () => {
    const onOpenConversation = vi.fn();
    const sharedApi = new AnvilApiClient();
    const sharedRefresh = vi.fn().mockResolvedValue(undefined);
    const noopSse: BenchEventsStreamFactory = vi.fn(() => ({ close: vi.fn() }));

    const { rerender } = render(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "ready" }),
        })}
        sseFactory={noopSse}
        onOpenConversation={onOpenConversation}
      />
    );

    const firstIframe = screen.getByTitle("Hermes Runtime runtime viewport") as HTMLIFrameElement;
    const firstWindow = { postMessage: vi.fn() } as unknown as Window;
    Object.defineProperty(firstIframe, "contentWindow", {
      value: firstWindow,
      configurable: true,
    });

    // Initial handshake completes
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: firstWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "hermes",
              version: "2.0.0",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });

    // Unmount viewport during upgrading (same sandbox, same adapter & embed_url)
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "upgrading" }),
        })}
        sseFactory={noopSse}
        onOpenConversation={onOpenConversation}
        pendingConversationKey="conv-after-upgrade"
      />
    );
    expect(screen.queryByTitle("Hermes Runtime runtime viewport")).toBeNull();
    expect(onOpenConversation).not.toHaveBeenCalled();

    // Return to ready with unchanged adapter/URL: must NOT prematurely fire conv-after-upgrade
    rerender(
      <ActiveBench
        context={makeContext({
          api: sharedApi,
          refreshBench: sharedRefresh,
          bench: makeBench({ status: "ready" }),
        })}
        sseFactory={noopSse}
        onOpenConversation={onOpenConversation}
        pendingConversationKey="conv-after-upgrade"
      />
    );

    const remountedIframe = screen.getByTitle("Hermes Runtime runtime viewport") as HTMLIFrameElement;
    const secondPostMessage = vi.fn();
    const secondWindow = { postMessage: secondPostMessage } as unknown as Window;
    Object.defineProperty(remountedIframe, "contentWindow", {
      value: secondWindow,
      configurable: true,
    });

    expect(onOpenConversation).not.toHaveBeenCalled();

    // Once remounted iframe emits runtime:ready, deep link fires exactly once
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: secondWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "hermes",
              version: "2.0.0",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });

    expect(secondPostMessage).toHaveBeenCalledWith(
      {
        type: "anvil:open-conversation",
        payload: { conversationKey: "conv-after-upgrade" },
      },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(onOpenConversation).toHaveBeenCalledTimes(1);
    expect(onOpenConversation).toHaveBeenCalledWith("conv-after-upgrade");
  });

  it("handles partial runtime.ui payload without capabilities without crashing (F7)", () => {
    const partialBench = makeBench();
    // Simulate partial backend payload omitting capabilities
    delete (partialBench.runtime.ui as { capabilities?: unknown }).capabilities;

    render(<ActiveBench context={makeContext({ bench: partialBench })} />);
    expect(screen.getByTitle("Hermes Runtime runtime viewport")).toBeTruthy();
    expect(screen.getByTestId("tb-linked-prd").textContent).toContain("No PRD");
  });

  it("silently drops foreign origins and mismatched source, and syncs anvil:theme with exact targetOrigin", () => {
    const context = makeContext({ theme: "light" });
    const onOpenConversation = vi.fn();

    const { rerender } = render(
      <ActiveBench
        context={context}
        onOpenConversation={onOpenConversation}
        pendingWorktree={{ path: "web/src/views", branch: "agent/t503" }}
      />
    );

    const iframe = screen.getByTitle("Hermes Runtime runtime viewport") as HTMLIFrameElement;
    const postMessageSpy = vi.fn();
    const mockContentWindow = {
      postMessage: postMessageSpy,
    } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", {
      value: mockContentWindow,
      configurable: true,
    });

    // Foreign origin must be dropped silently
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "https://evil.example.test",
          source: mockContentWindow,
          data: {
            type: "runtime:active-context",
            payload: { title: "Spoofed", conversationKey: "spoof" },
          },
        })
      );
    });
    expect(screen.queryByTestId("tb-active-context")).toBeNull();

    // Mismatched source window must be dropped silently even if origin matches
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: window,
          data: {
            type: "runtime:connection",
            payload: { state: "offline" },
          },
        })
      );
    });
    expect(screen.getByTestId("tb-viewport-state").textContent).not.toContain(
      "Offline"
    );

    // Valid runtime:ready triggers theme sync with exact targetOrigin (never "*")
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockContentWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "hermes",
              version: "2.0.1",
              capabilities: { theme_sync: true },
            },
          },
        })
      );
    });

    expect(postMessageSpy).toHaveBeenCalledWith(
      { type: "anvil:theme", payload: { theme: "vellum" } },
      DEFAULT_RUNTIME_ORIGIN
    );

    // Theme change syncs anvil:theme -> "night" with exact targetOrigin
    postMessageSpy.mockClear();
    rerender(
      <ActiveBench
        context={makeContext({ theme: "dark" })}
        onOpenConversation={onOpenConversation}
        pendingConversationKey="conv-99"
        pendingWorktree={{ path: "web/src/views", branch: "agent/t503" }}
      />
    );

    expect(postMessageSpy).toHaveBeenCalledWith(
      { type: "anvil:theme", payload: { theme: "night" } },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(postMessageSpy).toHaveBeenCalledWith(
      { type: "anvil:open-conversation", payload: { conversationKey: "conv-99" } },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(postMessageSpy).toHaveBeenCalledWith(
      {
        type: "anvil:focus-worktree",
        payload: { path: "web/src/views", branch: "agent/t503" },
      },
      DEFAULT_RUNTIME_ORIGIN
    );
    expect(onOpenConversation).toHaveBeenCalledWith("conv-99");

    for (const [, targetOrigin] of postMessageSpy.mock.calls) {
      expect(targetOrigin).toBe(DEFAULT_RUNTIME_ORIGIN);
      expect(targetOrigin).not.toBe("*");
    }
  });

  it("rejects unsafe embed_url and never renders an iframe", () => {
    const context = makeContext({
      bench: makeBench({
        runtime: {
          adapter: "hermes",
          version: "2.0.0",
          image_current: true,
          toolchains: [],
          ui: {
            adapter: "hermes",
            display_name: "Hermes Runtime",
            version: "2.0.0",
            embed_url: "javascript:alert(1)",
            capabilities: {
              embedded_viewport: true,
              deep_link_conversation: true,
              native_swarm_board: true,
              guest_invites: true,
              theme_sync: true,
            },
          },
        },
      }),
    });

    render(<ActiveBench context={context} />);
    expect(document.querySelector("iframe")).toBeNull();
    expect(screen.getByText("Embedded runtime viewport blocked")).toBeTruthy();
  });

  it("rejects invalid bridge payloads cleanly", () => {
    expect(parseInboundBridgeMessage(null)).toBeNull();
    expect(parseInboundBridgeMessage({ type: "unknown", payload: {} })).toBeNull();
    expect(
      parseInboundBridgeMessage({
        type: "runtime:connection",
        payload: { state: "invalid-state" },
      })
    ).toBeNull();
  });
});

describe("ActiveBench toggleable right State & Swarm drawer", () => {
  it("toggles drawer open/closed with custom drawerContent and Escape key", () => {
    const context = makeContext();
    render(
      <ActiveBench
        context={context}
        drawerContent={<div data-testid="custom-drawer">Custom Swarm Pane</div>}
      />
    );

    const toggleBtn = screen.getByRole("button", { name: "State & Swarm" });
    expect(toggleBtn.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("custom-drawer")).toBeNull();

    // Open drawer
    fireEvent.click(toggleBtn);
    expect(toggleBtn.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByTestId("custom-drawer")).toBeTruthy();

    // Close via Escape key
    fireEvent.keyDown(window, { key: "Escape" });
    expect(toggleBtn.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("custom-drawer")).toBeNull();

    // Re-open and close via Close button
    fireEvent.click(toggleBtn);
    expect(screen.getByTestId("custom-drawer")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Close State and Swarm drawer" })
    );
    expect(screen.queryByTestId("custom-drawer")).toBeNull();
  });
});

describe("ActiveBench RuntimeCapabilityFlags, iframe contract, scoped SSE, and live activity pulse (T904)", () => {
  it("sets data-anvil-runtime='true' and required sandbox flags without allow-top-navigation", () => {
    render(<ActiveBench context={makeContext()} />);
    const iframe = screen.getByTitle(
      "Hermes Runtime runtime viewport"
    ) as HTMLIFrameElement;
    expect(iframe.getAttribute("data-anvil-runtime")).toBe("true");
    const sandbox = iframe.getAttribute("sandbox") ?? "";
    expect(sandbox).toContain("allow-scripts");
    expect(sandbox).toContain("allow-same-origin");
    expect(sandbox).toContain("allow-modals");
    expect(sandbox).toContain("allow-popups-to-escape-sandbox");
    expect(sandbox).not.toContain("allow-top-navigation");
  });

  it("enforces all 5 RuntimeCapabilityFlags cleanly when disabled", () => {
    // 1. embedded_viewport: false -> clean headless fallback card, zero iframe
    const headlessBench = makeBench();
    headlessBench.runtime.ui.capabilities.embedded_viewport = false;
    const { unmount } = render(
      <ActiveBench context={makeContext({ bench: headlessBench })} />
    );
    expect(document.querySelector("iframe")).toBeNull();
    expect(screen.getByText("Embedded viewport disabled by runtime")).toBeTruthy();
    unmount();

    // 2. deep_link_conversation: false, theme_sync: false, guest_invites: false, native_swarm_board: false
    const restrictedBench = makeBench();
    restrictedBench.runtime.ui.capabilities = {
      embedded_viewport: true,
      deep_link_conversation: false,
      native_swarm_board: false,
      guest_invites: false,
      theme_sync: false,
    };
    const onOpenConversation = vi.fn();
    render(
      <ActiveBench
        context={makeContext({ bench: restrictedBench })}
        initialDrawerOpen={true}
        pendingConversationKey="conv-blocked"
        onOpenConversation={onOpenConversation}
      />
    );

    const iframe = screen.getByTitle(
      "Hermes Runtime runtime viewport"
    ) as HTMLIFrameElement;
    const postMessageSpy = vi.fn();
    const mockWindow = { postMessage: postMessageSpy } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", {
      value: mockWindow,
      configurable: true,
    });

    // Emit runtime:ready and runtime:active-context
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockWindow,
          data: {
            type: "runtime:ready",
            payload: {
              adapter: "hermes",
              version: "2.0.0",
              capabilities: {},
            },
          },
        })
      );
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: DEFAULT_RUNTIME_ORIGIN,
          source: mockWindow,
          data: {
            type: "runtime:active-context",
            payload: { title: "Review thread", conversationKey: "conv-1" },
          },
        })
      );
    });

    // theme_sync: false -> no anvil:theme sent; deep_link_conversation: false -> no anvil:open-conversation sent
    expect(postMessageSpy).not.toHaveBeenCalled();
    expect(onOpenConversation).not.toHaveBeenCalled();
    expect(screen.getByTestId("cap-notice-deep-link")).toBeTruthy();
    expect(screen.getByTestId("cap-notice-drawer-deep-link")).toBeTruthy();
    expect(screen.getByTestId("cap-notice-swarm-board")).toBeTruthy();
    expect(screen.getByTestId("cap-notice-drawer-swarm")).toBeTruthy();
    expect(screen.getByTestId("cap-notice-guest-invites")).toBeTruthy();
    expect(screen.getByText(/sync disabled/i)).toBeTruthy();
  });

  it("drives activity pulse polyline dynamically from live SSE and runtime bridge events and scopes benchEventsUrl", () => {
    let activeHandlers: BenchEventStreamHandlers | null = null;
    const requestedUrls: string[] = [];
    const factory: BenchEventsStreamFactory = vi.fn(({ url, handlers }) => {
      requestedUrls.push(url);
      activeHandlers = handlers;
      return { close: vi.fn() };
    });

    render(
      <ActiveBench
        context={makeContext({
          activeBenchId: "sbx-bob",
          bench: makeBench({
            sandbox_id: "sbx-bob",
            status: "provisioning",
          }),
        })}
        sseFactory={factory}
      />
    );

    // benchEventsUrl scoped with activeBenchId
    expect(requestedUrls[0]).toBe("/api/v1/me/bench/events?bench_id=sbx-bob");

    const pulseSvg = screen.getByTestId("activity-pulse-svg");
    const polyline = pulseSvg.querySelector("polyline")!;
    const initialPoints = polyline.getAttribute("points");
    expect(pulseSvg.getAttribute("data-pulse-events")).toBe("0");

    // Emit live SSE event -> pulse event count increments and polyline geometry updates
    act(() => {
      activeHandlers?.onEvent(
        {
          event: "provisioning_progress",
          sandbox_id: "sbx-bob",
          stage: "creating_volume",
          step: 2,
          total_steps: 6,
          message: "Preparing volume",
        },
        "evt-2"
      );
    });

    expect(pulseSvg.getAttribute("data-pulse-events")).toBe("1");
    expect(polyline.getAttribute("points")).not.toBe(initialPoints);
  });
});
