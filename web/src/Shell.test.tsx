import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AnvilApiClient,
  ApiError,
  CSRF_HEADER_NAME,
  mapPlainLanguageError,
  type BenchResponse,
  type BenchesResponse,
  type SessionResponse,
} from "./api";
import {
  App,
  OperatorConsole,
  isSafeSameOriginSwitchPath,
  resolveAllowedRuntimeOrigins,
  type WorkspaceSlotContext,
} from "./App";
import { Shell } from "./components/Shell";

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute("data-theme");
  window.history.replaceState(null, "", "#active");
});

function relativeLuminance(hex: string): number {
  const clean = hex.replace("#", "");
  const r = Number.parseInt(clean.slice(0, 2), 16) / 255;
  const g = Number.parseInt(clean.slice(2, 4), 16) / 255;
  const b = Number.parseInt(clean.slice(4, 6), 16) / 255;
  const linearize = (v: number) =>
    v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function parseCssThemeTokens(
  css: string,
  selectorMarker: string
): Record<string, string> {
  const start = css.indexOf(selectorMarker);
  if (start === -1) return {};
  const openBrace = css.indexOf("{", start);
  const closeBrace = css.indexOf("}", openBrace);
  const block = css.slice(openBrace + 1, closeBrace);
  const tokens: Record<string, string> = {};
  for (const match of block.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    tokens[match[1]] = match[2].trim();
  }
  return tokens;
}

describe("AnvilApiClient CSRF, abort handling, and plain-language errors", () => {
  it("bootstraps session CSRF token and attaches X-Anvil-CSRF-Token on mutations", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.endsWith("/me/session")) {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "admin",
            csrf_token: "csrf1.testpayload.testsig",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              [CSRF_HEADER_NAME]: "csrf1.testpayload.testsig",
            },
          }
        );
      }
      return new Response(
        JSON.stringify({
          invite_id: "inv-1",
          sandbox_id: "sbx-alice",
          join_path: "/_anvil/join/tok-1",
          created_at: "2026-12-26T10:00:00Z",
          expires_at: "2026-12-27T10:00:00Z",
          max_uses: 3,
          uses: 0,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } }
      );
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    const invite = await client.createInvite({ label: "pairing", max_uses: 3 });
    expect(invite.invite_id).toBe("inv-1");
    expect(calls).toHaveLength(2);
    expect(calls[0].url).toBe("/api/v1/me/session");
    expect(calls[1].url).toBe("/api/v1/me/invites");
    const postHeaders = new Headers(calls[1].init?.headers);
    expect(postHeaders.get(CSRF_HEADER_NAME)).toBe("csrf1.testpayload.testsig");
    expect(postHeaders.get("Content-Type")).toBe("application/json");
    expect(calls[1].init?.credentials).toBe("same-origin");
    expect(calls[1].init?.cache).toBe("no-store");
  });

  it("maps 403 and 503 responses into plain-language ApiError without raw snake_case", async () => {
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.endsWith("/admin/users")) {
        return new Response(
          JSON.stringify({
            error: "admin_required",
            message: "administrator privileges are required",
          }),
          { status: 403, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          error: "replay_cache_full",
          message: "identity replay protection temporarily saturated",
        }),
        {
          status: 503,
          headers: {
            "Content-Type": "application/json",
            "Retry-After": "5",
          },
        }
      );
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });

    await expect(client.listAdminUsers()).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      code: "admin_required",
    });

    try {
      await client.getMyBench();
      expect.unreachable("expected 503 ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(503);
      expect(apiErr.retryAfterSeconds).toBe(5);
      expect(apiErr.userMessage).toContain("5 seconds");
      expect(apiErr.userMessage).not.toContain("replay_cache_full");
    }

    expect(mapPlainLanguageError(403, "csrf_origin_mismatch")).not.toContain(
      "csrf_origin_mismatch"
    );
    expect(mapPlainLanguageError(503, "backend_unavailable")).not.toContain(
      "backend_unavailable"
    );
  });

  it("converts malformed JSON and empty 200 bodies into typed ApiError (F5)", async () => {
    const htmlFetch: typeof fetch = vi.fn(
      async () =>
        new Response("<html><body>Login</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        })
    );
    const htmlClient = new AnvilApiClient({ fetchImpl: htmlFetch });
    await expect(htmlClient.bootstrapSession()).rejects.toMatchObject({
      name: "ApiError",
      code: "invalid_json",
    });

    const emptyFetch: typeof fetch = vi.fn(
      async () => new Response("", { status: 200 })
    );
    const emptyClient = new AnvilApiClient({ fetchImpl: emptyFetch });
    await expect(emptyClient.getMyBench()).rejects.toMatchObject({
      name: "ApiError",
      code: "empty_response",
    });
  });

  it("preserves AbortSignal cancellation instead of converting it to network_error (F6)", async () => {
    const controller = new AbortController();
    const abortErr = new DOMException("Aborted", "AbortError");
    const mockFetch: typeof fetch = vi.fn(async () => {
      throw abortErr;
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    controller.abort(abortErr);

    await expect(client.getMyBench(controller.signal)).rejects.toBe(abortErr);
  });
});

describe("Vellum Drafting & Blueprint Night token and HTML hygiene", () => {
  const indexHtml = readFileSync(resolve(process.cwd(), "index.html"), "utf8");
  const tokensCss = readFileSync(
    resolve(process.cwd(), "src/styles/tokens.css"),
    "utf8"
  );
  const shellCss = readFileSync(
    resolve(process.cwd(), "src/styles/shell.css"),
    "utf8"
  );

  it("contains zero external CDNs, zero remote fonts, and zero inline scripts", () => {
    const htmlWithoutSvgXmlns = indexHtml.replace(
      /xmlns='http:\/\/www\.w3\.org\/2000\/svg'/g,
      ""
    );
    for (const content of [htmlWithoutSvgXmlns, tokensCss, shellCss]) {
      expect(content).not.toMatch(/https?:\/\//i);
      expect(content).not.toMatch(/fonts\.googleapis\.com/i);
      expect(content).not.toMatch(/unpkg\.com|jsdelivr\.net|cdnjs\./i);
    }
    expect(indexHtml).toContain('content="__ANVIL_CSP_NONCE__"');
    expect(indexHtml).toContain("data:image/svg+xml");
    const scriptTags = indexHtml.match(/<script\b[^>]*>/gi) ?? [];
    expect(scriptTags.length).toBeGreaterThan(0);
    for (const tag of scriptTags) {
      expect(tag).toMatch(/\bsrc="/i);
    }
  });

  it("enforces data-theme light/dark tokens, 12px floor, 3px amber focus, and 1360px title-block wrap", () => {
    expect(tokensCss).toContain(':root[data-theme="light"]');
    expect(tokensCss).toContain(':root[data-theme="dark"]');
    expect(tokensCss).toContain("outline: 3px solid var(--focus)");
    expect(shellCss).toContain("@media (max-width: 1360px)");
    expect(shellCss).toContain(".title-block");

    for (const css of [tokensCss, shellCss]) {
      const matches = [...css.matchAll(/font-size:\s*(\d+)px/gi)];
      for (const m of matches) {
        expect(Number(m[1])).toBeGreaterThanOrEqual(12);
      }
    }
  });

  it("meets WCAG 2.2 AA (>= 4.5:1) contrast using parsed CSS tokens from tokens.css (F11)", () => {
    const light = parseCssThemeTokens(tokensCss, ':root[data-theme="light"]');
    const dark = parseCssThemeTokens(tokensCss, ':root[data-theme="dark"]');

    const pairs: Array<[string, string, string]> = [
      ["Vellum ink on vellum ground", light["--ink"], light["--vellum"]],
      ["Vellum muted on plate", light["--muted"], light["--plate"]],
      ["Prussian ink on Prussian frame", light["--frame-ink"], light["--frame"]],
      [
        "Light primary button text on hover",
        light["--primary-ink"],
        light["--primary-hover-bg"],
      ],
      [
        "Light danger button text on hover",
        light["--danger-ink"],
        light["--danger-hover-bg"],
      ],
      ["Blueprint Night ink on night plate", dark["--ink"], dark["--plate"]],
      ["Blueprint Night muted on night plate", dark["--muted"], dark["--plate"]],
      [
        "Blueprint Night primary button text on hover",
        dark["--primary-ink"],
        dark["--primary-hover-bg"],
      ],
      [
        "Blueprint Night danger button text on hover",
        dark["--danger-ink"],
        dark["--danger-hover-bg"],
      ],
    ];

    for (const [label, fg, bg] of pairs) {
      expect(fg, `${label} fg token`).toMatch(/^#[0-9a-f]{6}$/i);
      expect(bg, `${label} bg token`).toMatch(/^#[0-9a-f]{6}$/i);
      expect(contrastRatio(fg, bg), label).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe("Shell and pluggable App workspace slots", () => {
  it("keeps accessible names on collapsed rail buttons and renders Cmd+K switcher & guest banner (F7)", () => {
    const onWorkspaceChange = vi.fn();
    const onSelectBench = vi.fn();
    const onToggleTheme = vi.fn();
    const onReturnOwnBench = vi.fn();
    const onSignOut = vi.fn();
    const onSignInAgain = vi.fn();

    render(
      <Shell
        workspace="active"
        onWorkspaceChange={onWorkspaceChange}
        theme="light"
        onToggleTheme={onToggleTheme}
        username="alice"
        role="admin"
        activeBenchLabel="@bob"
        activeBenchStatus="Ready"
        activeRuntimeName="Custom Adapter 2.0"
        isGuestSession={true}
        guestOwnerLabel="@bob"
        onReturnOwnBench={onReturnOwnBench}
        benches={[
          {
            sandboxId: "sbx-alice",
            ownerLabel: "@alice",
            label: "My Bench",
            status: "Ready",
            isOwn: true,
          },
          {
            sandboxId: "sbx-bob",
            ownerLabel: "@bob",
            label: "Bob's Bench",
            status: "Ready",
            isOwn: false,
          },
        ]}
        onSelectBench={onSelectBench}
        signedOut={false}
        onSignOut={onSignOut}
        onSignInAgain={onSignInAgain}
      >
        <div>Active workspace content</div>
      </Shell>
    );

    expect(screen.getByText(/Custom Adapter 2\.0/)).toBeTruthy();
    expect(screen.getByTestId("guest-banner")).toBeTruthy();

    // Collapse the rail and confirm nav buttons retain accessible names (F7)
    fireEvent.click(
      screen.getByRole("button", { name: "Collapse navigation rail" })
    );
    expect(screen.getByTestId("app-shell").className).toContain("rail-collapsed");
    expect(screen.getByRole("button", { name: "Active Bench" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "State & Swarm" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Operator Console" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Return to my bench" }));
    expect(onReturnOwnBench).toHaveBeenCalledTimes(1);

    // Trigger Cmd+K switcher dialog
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const searchInput = screen.getByPlaceholderText(/Search @bench/i);
    fireEvent.change(searchInput, { target: { value: "alice" } });
    fireEvent.click(screen.getByRole("option", { name: /@alice · My Bench/i }));
    expect(onSelectBench).toHaveBeenCalledWith("sbx-alice");
  });

  it("invokes real switch_path handoff on bench switch and return-to-own (F1)", async () => {
    const onSwitchBench = vi.fn(async () => {});
    const session: SessionResponse = {
      principal: "human:" + "a".repeat(64),
      username: "alice",
      role: "admin",
      csrf_token: "csrf1.alice.sig",
      expires_at: "2026-12-27T00:00:00Z",
    };
    const benches: BenchesResponse = {
      active_sandbox_id: "sbx-alice",
      owned: [
        {
          sandbox_id: "sbx-alice",
          owner_principal: session.principal,
          owner_username: "alice",
          track: "admin",
          status: "Ready",
          relationship: "owner",
          switch_path: "/_anvil/mine",
        },
      ],
      invited: [
        {
          sandbox_id: "sbx-bob",
          owner_principal: "human:" + "b".repeat(64),
          owner_username: "bob",
          track: "guest",
          status: "Ready",
          relationship: "collaborator",
          switch_path: "/_anvil/switch/sbx-bob",
        },
      ],
      invites: [],
    };

    expect(isSafeSameOriginSwitchPath("/_anvil/switch/sbx-bob")).toBe(true);
    expect(isSafeSameOriginSwitchPath("/_anvil/mine")).toBe(true);
    expect(isSafeSameOriginSwitchPath("https://evil.example/steal")).toBe(false);
    expect(isSafeSameOriginSwitchPath("//evil.example/steal")).toBe(false);

    render(
      <App
        skipBootstrap={true}
        initialSession={session}
        initialBenches={benches}
        onSwitchBench={onSwitchBench}
      />
    );

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.click(screen.getByRole("option", { name: /@bob · bob's Bench/i }));
    await waitFor(() => {
      expect(onSwitchBench).toHaveBeenCalledWith(
        "/_anvil/switch/sbx-bob",
        "sbx-bob"
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Return to my bench" }));
    await waitFor(() => {
      expect(onSwitchBench).toHaveBeenCalledWith("/_anvil/mine", "sbx-alice");
    });
  });

  it("handles sign-out callback and keeps recovery card visible on repeated 401 reauth (F2, F3)", async () => {
    const onSignOut = vi.fn(async () => {});
    let sessionStatus = 200;
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.endsWith("/me/session")) {
        if (sessionStatus === 401) {
          return new Response(
            JSON.stringify({ error: "missing_identity", message: "unauth" }),
            { status: 401, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "admin",
            csrf_token: "csrf1.a.sig",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/me/bench")) {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "admin",
            track: "admin",
            sandbox_id: "sbx-alice",
            status: "Ready",
            open_url: "https://runtime.bench.example.test/",
            storage: {
              used_bytes: 1024,
              limit_bytes: 16 * 1024 * 1024 * 1024,
              used_inodes: 100,
              limit_inodes: 524288,
            },
            runtime: {
              adapter: "hermes",
              version: "1.0.0",
              image_current: true,
              toolchains: [],
              ui: {
                adapter: "hermes",
                display_name: "Hermes",
                version: "1.0.0",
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
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          active_sandbox_id: "sbx-alice",
          owned: [],
          invited: [],
          invites: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    render(<App apiClient={client} onSignOut={onSignOut} />);

    await waitFor(() => {
      expect(screen.getAllByText("@alice").length).toBeGreaterThan(0);
    });

    // Open identity menu and sign out
    fireEvent.click(screen.getByRole("button", { name: /Admin @alice/i }));
    fireEvent.click(
      screen.getByRole("menuitem", { name: "Sign out of Anvil Bench" })
    );

    await waitFor(() => {
      expect(onSignOut).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("signed-out-screen")).toBeTruthy();
    });
    expect(client.getCsrfToken()).toBeNull();

    // Repeated 401 on Sign in again must stay on the recovery card (F3)
    sessionStatus = 401;
    fireEvent.click(screen.getByRole("button", { name: "Sign in again" }));
    await waitFor(() => {
      expect(screen.getByTestId("signed-out-screen")).toBeTruthy();
      expect(screen.getByRole("alert").textContent).toContain("session has expired");
    });
  });

  it("preserves #admin deep link during async bootstrap for admins and shows neutral loading/error states (F4, F8)", async () => {
    window.history.replaceState(null, "", "#admin");

    let resolveSession!: (res: Response) => void;
    const mockFetch: typeof fetch = vi.fn((input) => {
      const url = String(input);
      if (url.endsWith("/me/session")) {
        return new Promise<Response>((resolve) => {
          resolveSession = resolve;
        });
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({ error: "backend_unavailable", message: "down" }),
          { status: 503, headers: { "Content-Type": "application/json" } }
        )
      );
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    render(
      <App
        apiClient={client}
        slots={{
          admin: <div data-testid="slot-admin">Admin Console Loaded</div>,
        }}
      />
    );

    // While bootstrap is pending, do NOT falsely display Connected/operator/Ready (F8)
    // and do NOT discard #admin before role resolves (F4)
    expect(screen.queryByText("Connected")).toBeNull();
    expect(screen.queryByText("@operator")).toBeNull();
    expect(window.location.hash).toBe("#admin");

    resolveSession(
      new Response(
        JSON.stringify({
          principal: "human:" + "a".repeat(64),
          username: "alice",
          role: "admin",
          csrf_token: "csrf1.a.sig",
          expires_at: "2026-12-27T00:00:00Z",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    await waitFor(() => {
      expect(screen.getByTestId("slot-admin")).toBeTruthy();
    });
    expect(window.location.hash).toBe("#admin");
    // 503 from /me/bench shows plain-language error and never "Connected"
    expect(screen.getByRole("alert").textContent).toContain(
      "temporarily unavailable"
    );
    expect(screen.queryByText("Connected")).toBeNull();
  });

  it("hides admin console for members, toggles data-theme, and mounts pluggable App slots", () => {
    const session: SessionResponse = {
      principal: "human:" + "b".repeat(64),
      username: "bob",
      role: "member",
      csrf_token: "csrf1.bob.sig",
      expires_at: "2026-12-27T00:00:00Z",
    };
    const bench: BenchResponse = {
      principal: session.principal,
      username: "bob",
      role: "member",
      track: "guest",
      sandbox_id: "sbx-bob",
      status: "Ready",
      open_url: "https://runtime.bench.example.test/",
      storage: {
        used_bytes: 2 * 1024 * 1024 * 1024,
        limit_bytes: 16 * 1024 * 1024 * 1024,
        used_inodes: 12000,
        limit_inodes: 524288,
      },
      runtime: {
        adapter: "hermes",
        version: "0.9.0",
        image_current: true,
        toolchains: ["Node v24", "Rust"],
        ui: {
          adapter: "hermes",
          display_name: "Hermes Runtime",
          version: "0.9.0",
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
    };
    const benches: BenchesResponse = {
      active_sandbox_id: "sbx-bob",
      owned: [
        {
          sandbox_id: "sbx-bob",
          owner_principal: session.principal,
          owner_username: "bob",
          track: "guest",
          status: "Ready",
          relationship: "owner",
          switch_path: "/_anvil/mine",
        },
      ],
      invited: [],
      invites: [],
    };

    render(
      <App
        skipBootstrap={true}
        initialSession={session}
        initialBench={bench}
        initialBenches={benches}
        slots={{
          active: (ctx) => (
            <div data-testid="slot-active">
              Active slot ({ctx.theme}) · {ctx.bench?.runtime.ui.display_name}
            </div>
          ),
          benches: <div data-testid="slot-benches">Benches slot</div>,
          capabilities: (
            <div data-testid="slot-capabilities">Capabilities slot</div>
          ),
          swarm: <div data-testid="slot-swarm">Swarm slot</div>,
          admin: <div data-testid="slot-admin">Admin slot</div>,
        }}
      />
    );

    expect(document.documentElement.dataset.theme).toBe("light");
    expect(screen.getByTestId("slot-active").textContent).toContain(
      "Hermes Runtime"
    );
    expect(
      screen.queryByRole("button", { name: "Operator Console" })
    ).toBeNull();

    fireEvent.click(
      screen.getByRole("button", { name: /Switch to Blueprint Night theme/i })
    );
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(screen.getByTestId("slot-active").textContent).toContain("(dark)");

    fireEvent.click(screen.getByRole("button", { name: "State & Swarm" }));
    expect(screen.getByTestId("slot-swarm")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Benches & Invites" }));
    expect(screen.getByTestId("slot-benches")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Capabilities" }));
    expect(screen.getByTestId("slot-capabilities")).toBeTruthy();
  });

  it("uses local-lock recovery screen by default on sign-out without navigating to /logout (F2)", async () => {
    const session: SessionResponse = {
      principal: "human:" + "a".repeat(64),
      username: "alice",
      role: "admin",
      csrf_token: "csrf1.a.sig",
      expires_at: "2026-12-27T00:00:00Z",
    };

    render(<App skipBootstrap={true} initialSession={session} />);

    fireEvent.click(screen.getByRole("button", { name: /Admin @alice/i }));
    fireEvent.click(
      screen.getByRole("menuitem", { name: "Sign out of Anvil Bench" })
    );

    await waitFor(() => {
      expect(screen.getByTestId("signed-out-screen")).toBeTruthy();
    });
    expect(screen.getByTestId("signed-out-screen").textContent).toContain(
      "upstream identity provider session remains active"
    );
  });

  it("preserves #admin hash on transient 503 session failure without mounting admin slot (R2-1)", async () => {
    window.history.replaceState(null, "", "#admin");

    const mockFetch: typeof fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ error: "backend_unavailable", message: "down" }),
          { status: 503, headers: { "Content-Type": "application/json" } }
        )
    );

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    render(
      <App
        apiClient={client}
        slots={{
          admin: <div data-testid="slot-admin">Admin Console Loaded</div>,
        }}
      />
    );

    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain(
        "temporarily unavailable"
      );
    });
    expect(window.location.hash).toBe("#admin");
    expect(screen.queryByTestId("slot-admin")).toBeNull();
  });

  it("rejects structurally incomplete getMyBench and listMyBenches payloads with typed ApiError (R2-2)", async () => {
    const incompleteBenchFetch: typeof fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ sandbox_id: "sbx-1", status: "Ready" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
    );
    const benchClient = new AnvilApiClient({ fetchImpl: incompleteBenchFetch });
    await expect(benchClient.getMyBench()).rejects.toMatchObject({
      name: "ApiError",
      code: "invalid_response",
    });

    const incompleteBenchesFetch: typeof fetch = vi.fn(
      async () =>
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
    );
    const benchesClient = new AnvilApiClient({
      fetchImpl: incompleteBenchesFetch,
    });
    await expect(benchesClient.listMyBenches()).rejects.toMatchObject({
      name: "ApiError",
      code: "invalid_response",
    });
  });

  it("keeps current workspace active when command palette bench switch fails (R2-4)", async () => {
    const onSwitchBench = vi.fn(async () => {
      throw new ApiError(503, "backend_unavailable", "Switch failed.");
    });
    const session: SessionResponse = {
      principal: "human:" + "a".repeat(64),
      username: "alice",
      role: "admin",
      csrf_token: "csrf1.a.sig",
      expires_at: "2026-12-27T00:00:00Z",
    };
    const benches: BenchesResponse = {
      active_sandbox_id: "sbx-alice",
      owned: [
        {
          sandbox_id: "sbx-alice",
          owner_principal: session.principal,
          owner_username: "alice",
          track: "admin",
          status: "Ready",
          relationship: "owner",
          switch_path: "/_anvil/mine",
        },
      ],
      invited: [
        {
          sandbox_id: "sbx-bob",
          owner_principal: "human:" + "b".repeat(64),
          owner_username: "bob",
          track: "guest",
          status: "Ready",
          relationship: "collaborator",
          switch_path: "/_anvil/switch/sbx-bob",
        },
      ],
      invites: [],
    };

    render(
      <App
        skipBootstrap={true}
        initialWorkspace="swarm"
        initialSession={session}
        initialBenches={benches}
        onSwitchBench={onSwitchBench}
        slots={{
          active: <div data-testid="slot-active">Active slot</div>,
          swarm: <div data-testid="slot-swarm">Swarm slot</div>,
        }}
      />
    );

    expect(screen.getByTestId("slot-swarm")).toBeTruthy();

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.click(screen.getByRole("option", { name: /@bob · bob's Bench/i }));

    await waitFor(() => {
      expect(onSwitchBench).toHaveBeenCalledTimes(1);
    });
    // Must stay on Swarm workspace when switch fails
    expect(screen.getByTestId("slot-swarm")).toBeTruthy();
    expect(screen.queryByTestId("slot-active")).toBeNull();
  });

  it("resolves server-injected runtime origin meta without self-authorizing API embed_url (F-002)", () => {
    expect(
      resolveAllowedRuntimeOrigins(["https://pinned.example.test"])
    ).toEqual(["https://pinned.example.test"]);

    // Without explicit prop or meta tag, returns undefined (falls back to DEFAULT_RUNTIME_ORIGIN).
    expect(resolveAllowedRuntimeOrigins(undefined)).toBeUndefined();

    // Unsubstituted placeholder and unsafe origins in meta tag are rejected.
    const badMeta = document.createElement("meta");
    badMeta.name = "anvil-runtime-origin";
    badMeta.content = "__ANVIL_RUNTIME_ORIGIN__";
    document.head.appendChild(badMeta);
    try {
      expect(resolveAllowedRuntimeOrigins(undefined)).toBeUndefined();
      badMeta.content = "http://insecure.example.test";
      expect(resolveAllowedRuntimeOrigins(undefined)).toBeUndefined();
      badMeta.content = "https://user:pass@evil.example.test";
      expect(resolveAllowedRuntimeOrigins(undefined)).toBeUndefined();
    } finally {
      badMeta.remove();
    }

    // Valid server-injected <meta name="anvil-runtime-origin"> pins ActiveBench and rejects mismatched API embed_url.
    const meta = document.createElement("meta");
    meta.name = "anvil-runtime-origin";
    meta.content = "https://pinned-rt.example.test";
    document.head.appendChild(meta);
    try {
      expect(resolveAllowedRuntimeOrigins(undefined)).toEqual([
        "https://pinned-rt.example.test",
      ]);

      const session: SessionResponse = {
        principal: "human:" + "a".repeat(64),
        username: "alice",
        role: "member",
        csrf_token: "csrf1.a.sig",
        expires_at: "2026-12-27T00:00:00Z",
      };
      const makeBench = (embedUrl: string): BenchResponse => ({
        principal: session.principal,
        username: "alice",
        role: "member",
        track: "guest",
        sandbox_id: "sbx-alice",
        status: "ready",
        open_url: embedUrl,
        storage: {
          used_bytes: 1024,
          limit_bytes: 16 * 1024 * 1024 * 1024,
          used_inodes: 100,
          limit_inodes: 524288,
        },
        runtime: {
          adapter: "pi-roam",
          version: "1.11.0",
          image_current: true,
          toolchains: [],
          ui: {
            adapter: "pi-roam",
            display_name: "Pi Roam",
            version: "1.11.0",
            embed_url: embedUrl,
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
      });

      const { unmount } = render(
        <App
          skipBootstrap={true}
          initialSession={session}
          initialBench={makeBench("https://untrusted-rt.example.test/")}
        />
      );
      expect(screen.getByText("Embedded runtime viewport blocked")).toBeTruthy();
      expect(document.querySelector("iframe.ab-iframe")).toBeNull();
      unmount();

      render(
        <App
          skipBootstrap={true}
          initialSession={session}
          initialBench={makeBench("https://pinned-rt.example.test/")}
        />
      );
      const iframe = document.querySelector<HTMLIFrameElement>("iframe.ab-iframe");
      expect(iframe).not.toBeNull();
      expect(iframe?.src).toBe("https://pinned-rt.example.test/");
    } finally {
      meta.remove();
    }
  });

  it("enforces 403 guard on OperatorConsole for non-admin sessions", () => {
    const navigate = vi.fn();
    const ctx: WorkspaceSlotContext = {
      api: new AnvilApiClient({
        fetchImpl: vi.fn(async () => new Response("{}", { status: 403 })),
      }),
      session: {
        principal: "human:" + "b".repeat(64),
        username: "bob",
        role: "member",
        csrf_token: "csrf1.bob.sig",
        expires_at: "2026-12-27T00:00:00Z",
      },
      bench: null,
      benches: null,
      activeBenchId: null,
      theme: "light",
      navigate,
      selectBench: vi.fn(async () => false),
      refreshBench: vi.fn(async () => {}),
      notify: vi.fn(),
    };

    render(<OperatorConsole context={ctx} />);
    expect(screen.getByTestId("operator-console-denied")).toBeTruthy();
    expect(screen.getByText("403 Forbidden")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Return to Active Bench" })
    );
    expect(navigate).toHaveBeenCalledWith("active");
  });
});
