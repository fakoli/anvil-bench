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
        embed_url: "https://runtime.bench.example.test/",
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

describe("validateEmbedUrl strict HTTPS origin validation", () => {
  it("accepts exact allowed HTTPS runtime origin", () => {
    const res = validateEmbedUrl("https://runtime.bench.example.test/session/1");
    expect(res).toEqual({
      valid: true,
      url: "https://runtime.bench.example.test/session/1",
      origin: DEFAULT_RUNTIME_ORIGIN,
    });
  });

  it("rejects http://, javascript:, wildcards, userinfo, and foreign origins", () => {
    const unsafeUrls = [
      "http://runtime.bench.example.test/",
      "javascript:alert(1)",
      "https://*.bench.example.test/",
      "https://alice:secret@runtime.bench.example.test/",
      "https://evil.example.test/",
      "data:text/html,<h1>x</h1>",
      "",
    ];

    for (const url of unsafeUrls) {
      const result = validateEmbedUrl(url);
      expect(result.valid, `expected ${url} to be rejected`).toBe(false);
    }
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
    expect(iframe.src).toBe("https://runtime.bench.example.test/");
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
            embed_url: "https://runtime.bench.example.test/",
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

    // Swap bench runtime dynamically to another adapter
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
            embed_url: "https://runtime.bench.example.test/",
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
