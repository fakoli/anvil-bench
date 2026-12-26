import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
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
import { App } from "./App";
import { Shell } from "./components/Shell";

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute("data-theme");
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

describe("AnvilApiClient CSRF & plain-language errors", () => {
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
    // Calling createInvite before bootstrapSession must auto-bootstrap CSRF first.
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
    // Ensure every <script> tag in index.html has a src attribute (no inline script body)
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

    // Verify no sub-12px font-size declaration exists in tokens.css or shell.css
    for (const css of [tokensCss, shellCss]) {
      const matches = [...css.matchAll(/font-size:\s*(\d+)px/gi)];
      for (const m of matches) {
        expect(Number(m[1])).toBeGreaterThanOrEqual(12);
      }
    }
  });

  it("meets WCAG 2.2 AA (>= 4.5:1) contrast on daylight and Blueprint Night pairs", () => {
    const pairs: Array<[string, string, string]> = [
      ["Vellum ink on vellum ground", "#112031", "#f0f4f8"],
      ["Vellum muted on plate", "#4b6178", "#fafcfe"],
      ["Prussian ink on Prussian frame", "#e8eef5", "#0e1b2a"],
      ["Primary button text on Prussian hover", "#ffffff", "#152538"],
      ["Danger button text on Drafting Red hover", "#ffffff", "#9c281e"],
      ["Blueprint Night ink on night plate", "#e8eef5", "#122133"],
      ["Blueprint Night muted on night plate", "#93a7be", "#122133"],
      ["Blueprint Night primary button text on hover", "#ffffff", "#305885"],
      ["Blueprint Night danger button text on hover", "#ffffff", "#9c281e"],
      ["Guest banner text on amber frame", "#fde68a", "#3d2807"],
    ];

    for (const [label, fg, bg] of pairs) {
      expect(contrastRatio(fg, bg), label).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe("Shell and pluggable App workspace slots", () => {
  it("renders persistent chrome, dynamic runtime name, Cmd+K switcher, guest banner, and signed-out card", () => {
    const onWorkspaceChange = vi.fn();
    const onSelectBench = vi.fn();
    const onToggleTheme = vi.fn();
    const onReturnOwnBench = vi.fn();
    const onSignOut = vi.fn();
    const onSignInAgain = vi.fn();

    const { rerender } = render(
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
    expect(screen.getByRole("button", { name: "Operator Console" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Return to my bench" }));
    expect(onReturnOwnBench).toHaveBeenCalledTimes(1);

    // Trigger Cmd+K switcher dialog
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const searchInput = screen.getByPlaceholderText(/Search @bench/i);
    fireEvent.change(searchInput, { target: { value: "alice" } });
    fireEvent.click(screen.getByRole("option", { name: /@alice · My Bench/i }));
    expect(onSelectBench).toHaveBeenCalledWith("sbx-alice");

    // Signed-out recovery screen
    rerender(
      <Shell
        workspace="active"
        onWorkspaceChange={onWorkspaceChange}
        theme="dark"
        onToggleTheme={onToggleTheme}
        username="alice"
        role="member"
        activeBenchLabel="@alice"
        activeBenchStatus="Ready"
        activeRuntimeName="Custom Adapter 2.0"
        isGuestSession={false}
        signedOut={true}
        onSignOut={onSignOut}
        onSignInAgain={onSignInAgain}
      >
        <div>Hidden</div>
      </Shell>
    );
    expect(screen.getByTestId("signed-out-screen")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Sign in again" }));
    expect(onSignInAgain).toHaveBeenCalledTimes(1);
  });

  it("hides admin console for members, toggles data-theme, and mounts all 5 pluggable App slots", () => {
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
          switch_path: "/_anvil/switch/sbx-bob",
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
    // Member must not see Operator Console in the rail
    expect(
      screen.queryByRole("button", { name: "Operator Console" })
    ).toBeNull();

    // Toggle Blueprint Night theme
    fireEvent.click(
      screen.getByRole("button", { name: /Switch to Blueprint Night theme/i })
    );
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(screen.getByTestId("slot-active").textContent).toContain("(dark)");

    // Switch between pluggable workspace slots
    fireEvent.click(screen.getByRole("button", { name: "State & Swarm" }));
    expect(screen.getByTestId("slot-swarm")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Benches & Invites" }));
    expect(screen.getByTestId("slot-benches")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Capabilities" }));
    expect(screen.getByTestId("slot-capabilities")).toBeTruthy();
  });
});
