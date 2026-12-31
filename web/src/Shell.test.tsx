import { clearLocations, lastLocation, rememberBench } from "./views/chatLocation";
import { clearChatDrafts } from "./views/chatDrafts";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AnvilApiClient,
  ApiError,
  CSRF_HEADER_NAME,
  createBenchScopedApi,
  mapPlainLanguageError,
  type BenchResponse,
  type BenchesResponse,
  type SessionResponse,
} from "./api";
import {
  App,
  OperatorConsole,
  isSafeLogoutUrl,
  isSafeSameOriginSwitchPath,
  parseWorkspacePath,
  resolveAllowedRuntimeOrigins,
  type WorkspaceSlotContext,
} from "./App";
import { Shell } from "./components/Shell";

afterEach(() => {
  cleanup();
  clearChatDrafts();
  clearLocations();
  document.documentElement.removeAttribute("data-theme");
  window.history.replaceState(null, "", "/#active");
  vi.restoreAllMocks();
});

type RGB = [number, number, number];

function hexToRgb(hex: string): RGB {
  const clean = hex.replace("#", "");
  return [
    Number.parseInt(clean.slice(0, 2), 16),
    Number.parseInt(clean.slice(2, 4), 16),
    Number.parseInt(clean.slice(4, 6), 16),
  ];
}

function parseColorToken(
  token: string
): { rgb: RGB; alpha: number } | null {
  const trimmed = token.trim();
  if (/^#[0-9a-f]{6}$/i.test(trimmed)) {
    return { rgb: hexToRgb(trimmed), alpha: 1 };
  }
  const rgbaMatch = trimmed.match(
    /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([0-9.]+)\s*)?\)$/i
  );
  if (rgbaMatch) {
    return {
      rgb: [
        Number.parseInt(rgbaMatch[1], 10),
        Number.parseInt(rgbaMatch[2], 10),
        Number.parseInt(rgbaMatch[3], 10),
      ],
      alpha: rgbaMatch[4] !== undefined ? Number.parseFloat(rgbaMatch[4]) : 1,
    };
  }
  return null;
}

function alphaComposite(fg: RGB, alpha: number, bg: RGB): RGB {
  return [
    fg[0] * alpha + bg[0] * (1 - alpha),
    fg[1] * alpha + bg[1] * (1 - alpha),
    fg[2] * alpha + bg[2] * (1 - alpha),
  ];
}

function relativeLuminanceRgb([r, g, b]: RGB): number {
  const linearize = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b);
}

function contrastRatioRgb(fg: RGB, bg: RGB): number {
  const l1 = relativeLuminanceRgb(fg);
  const l2 = relativeLuminanceRgb(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function contrastRatio(fgToken: string, bgToken: string, underHex?: string): number {
  const fg = parseColorToken(fgToken);
  const bg = parseColorToken(bgToken);
  if (!fg || !bg) {
    throw new Error(`Unparseable color token: fg=${fgToken} bg=${bgToken}`);
  }
  const effectiveBg =
    bg.alpha < 1 && underHex
      ? alphaComposite(bg.rgb, bg.alpha, hexToRgb(underHex))
      : bg.rgb;
  const effectiveFg =
    fg.alpha < 1
      ? alphaComposite(fg.rgb, fg.alpha, effectiveBg)
      : fg.rgb;
  return contrastRatioRgb(effectiveFg, effectiveBg);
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
    expect(mapPlainLanguageError(403, "cannot_modify_self")).toContain(
      "your own active account"
    );
    expect(mapPlainLanguageError(403, "cannot_modify_self")).not.toContain(
      "cannot_modify_self"
    );
    expect(mapPlainLanguageError(403, "cannot_delete_self")).toContain(
      "delete your own active account"
    );
    expect(mapPlainLanguageError(403, "cannot_delete_self")).not.toContain(
      "cannot_delete_self"
    );
    expect(mapPlainLanguageError(403, "protected_principal")).toContain(
      "protected operator account"
    );
    expect(mapPlainLanguageError(403, "protected_principal")).not.toContain(
      "protected_principal"
    );
    expect(mapPlainLanguageError(429, "replay_quota_exceeded", 5)).toContain(
      "5 seconds"
    );
    expect(mapPlainLanguageError(429, "replay_quota_exceeded")).not.toContain(
      "replay_quota_exceeded"
    );
    expect(mapPlainLanguageError(503, "backend_unavailable")).not.toContain(
      "backend_unavailable"
    );
  });

  it("auto-recovers once on 403 csrf_invalid / csrf_missing by refreshing CSRF token and retrying mutation", async () => {
    let inviteAttempts = 0;
    const seenTokens: Array<string | null> = [];
    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/me/session")) {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "member",
            csrf_token: "csrf1.fresh.token",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              [CSRF_HEADER_NAME]: "csrf1.fresh.token",
            },
          }
        );
      }
      if (url.endsWith("/me/invites")) {
        inviteAttempts += 1;
        seenTokens.push(new Headers(init?.headers).get(CSRF_HEADER_NAME));
        if (inviteAttempts === 1) {
          return new Response(
            JSON.stringify({
              error: "csrf_invalid",
              message: "stale csrf token",
            }),
            { status: 403, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            invite_id: "inv-recovered",
            sandbox_id: "sbx-alice",
            join_path: "/_anvil/join/sbx-alice/tok-recovered",
            created_at: "2026-12-26T10:00:00Z",
            expires_at: "2026-12-27T10:00:00Z",
            max_uses: 2,
            uses: 0,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("{}", { status: 404 });
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    client.setCsrfToken("csrf1.stale.token");

    const invite = await client.createInvite({ label: "pair", max_uses: 2 });
    expect(invite.invite_id).toBe("inv-recovered");
    expect(inviteAttempts).toBe(2);
    expect(seenTokens).toEqual(["csrf1.stale.token", "csrf1.fresh.token"]);
    expect(client.getCsrfToken()).toBe("csrf1.fresh.token");

    // Repeated 403 csrf_missing stops after one retry and surfaces ApiError (no infinite loop)
    let alwaysFailAttempts = 0;
    const alwaysFailFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.endsWith("/me/session")) {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "member",
            csrf_token: "csrf1.stillbad.token",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      alwaysFailAttempts += 1;
      return new Response(
        JSON.stringify({ error: "csrf_missing", message: "missing" }),
        { status: 403, headers: { "Content-Type": "application/json" } }
      );
    });
    const failClient = new AnvilApiClient({ fetchImpl: alwaysFailFetch });
    failClient.setCsrfToken("csrf1.initial");
    await expect(failClient.createInvite({})).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      code: "csrf_missing",
    });
    expect(alwaysFailAttempts).toBe(2);

    // Non-token CSRF errors (csrf_origin_mismatch) must NOT trigger a /me/session refresh or retry (F5)
    const originMismatchUrls: string[] = [];
    const originMismatchFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      originMismatchUrls.push(url);
      return new Response(
        JSON.stringify({
          error: "csrf_origin_mismatch",
          message: "origin mismatch",
        }),
        { status: 403, headers: { "Content-Type": "application/json" } }
      );
    });
    const mismatchClient = new AnvilApiClient({
      fetchImpl: originMismatchFetch,
    });
    mismatchClient.setCsrfToken("csrf1.valid.token");
    await expect(mismatchClient.createInvite({})).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      code: "csrf_origin_mismatch",
    });
    expect(originMismatchUrls).toEqual(["/api/v1/me/invites"]);
  });

  it("wires T901 Capabilities, signOut, MutateSwarmMemberRequest, and optional ?bench_id= endpoints", async () => {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const body =
        typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      calls.push({ method, url, body });

      if (url.endsWith("/me/session")) {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "member",
            sid: "sid-1",
            epoch: "ep-1",
            session_exp: 1900000000,
            csrf_token: "csrf1.t901.sig",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/me/capabilities/router-keys") && method === "POST") {
        return new Response(
          JSON.stringify({
            key: {
              key_id: "rk-1",
              label: "laptop",
              allowed_models: ["anvil/llm.primary"],
              status: "active",
              created_at: "2026-12-27T00:00:00Z",
            },
            plaintext_key: "sk-anvil-test-once",
          }),
          { status: 201, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/me/capabilities/router-keys/rk-1") && method === "PATCH") {
        return new Response(
          JSON.stringify({
            key_id: "rk-1",
            label: "laptop",
            allowed_models: ["anvil/llm.primary", "anvil/llm.fast"],
            status: "active",
            created_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/me/capabilities/router-keys/rk-1") && method === "DELETE") {
        return new Response(
          JSON.stringify({ key_id: "rk-1", status: "revoked" }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/me/capabilities/memory")) {
        return new Response(
          JSON.stringify({
            bank_id: "bank-alice",
            enrolled: true,
            content: "Prefer concise diffs.",
            updated_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/me/signout") && method === "POST") {
        return new Response(
          JSON.stringify({
            signed_out: true,
            logout_url: "https://auth.example.test/logout",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    const session = await client.getSession();
    expect(session.sid).toBe("sid-1");

    const created = await client.createRouterKey({
      label: "laptop",
      allowed_models: ["anvil/llm.primary"],
    });
    expect(created.plaintext_key).toBe("sk-anvil-test-once");

    const updated = await client.updateRouterKeyModels("rk-1", {
      allowed_models: ["anvil/llm.primary", "anvil/llm.fast"],
    });
    expect(updated.allowed_models).toEqual([
      "anvil/llm.primary",
      "anvil/llm.fast",
    ]);

    const revoked = await client.revokeRouterKey("rk-1");
    expect(revoked.status).toBe("revoked");

    const mem = await client.getMyMemory();
    expect(mem.enrolled).toBe(true);

    const savedMem = await client.updateMyMemory({
      bank_id: "bank-alice",
      content: "Prefer concise diffs.",
    });
    expect(savedMem.content).toBe("Prefer concise diffs.");

    await client.listSwarmBoards({ benchId: "sbx-bob" });
    await client.getSwarmBoard("swm-1", { benchId: "sbx-bob" });
    await client.getStatePrds({ benchId: "sbx-bob" });
    await client.getStateTasks("PRD-1", { benchId: "sbx-bob" });
    await client.mutateSwarmMember(
      "swm-1",
      {
        action: "update_budget",
        name: "verifier",
        budget: { maxTokens: 500000, onLimit: "pause" },
        force: true,
      },
      { benchId: "sbx-bob" }
    );

    expect(client.benchEventsUrl("sbx-bob")).toBe(
      "/api/v1/me/bench/events?bench_id=sbx-bob"
    );
    expect(client.swarmBoardEventsUrl("swm-1", "sbx-bob")).toBe(
      "/api/v1/me/swarms/swm-1/board/events?bench_id=sbx-bob"
    );

    const signOutResp = await client.signOut();
    expect(signOutResp.signed_out).toBe(true);
    expect(signOutResp.logout_url).toBe("https://auth.example.test/logout");
    expect(client.getCsrfToken()).toBeNull();

    expect(calls.some((c) => c.url === "/api/v1/me/swarms?bench_id=sbx-bob")).toBe(
      true
    );
    expect(
      calls.some((c) => c.url === "/api/v1/me/swarms/swm-1?bench_id=sbx-bob")
    ).toBe(true);
    expect(
      calls.some((c) => c.url === "/api/v1/me/state/prds?bench_id=sbx-bob")
    ).toBe(true);
    expect(
      calls.some(
        (c) => c.url === "/api/v1/me/state/tasks?prd=PRD-1&bench_id=sbx-bob"
      )
    ).toBe(true);
    expect(
      calls.some(
        (c) =>
          c.url === "/api/v1/me/swarms/swm-1/members?bench_id=sbx-bob" &&
          (c.body as { action?: string; name?: string })?.action ===
            "update_budget" &&
          (c.body as { name?: string })?.name === "verifier"
      )
    ).toBe(true);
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
  it("routes the repository instruction files to one readable Bench design guide", () => {
    const read = (name: string) => readFileSync(resolve(import.meta.dirname, "../..", name), "utf8");
    for (const entry of ["CLAUDE.md", "GEMINI.md"]) {
      expect(read(entry), entry).toMatch(/^@(?:\.\/)?AGENTS\.md$/m);
    }
    expect(read("AGENTS.md")).toContain("DESIGN.md");
    expect(read("DESIGN.md")).toContain("## Interaction");
  });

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
    for (const content of [indexHtml, tokensCss, shellCss]) {
      expect(content).not.toMatch(/https?:\/\//i);
      expect(content).not.toMatch(/fonts\.googleapis\.com/i);
      expect(content).not.toMatch(/unpkg\.com|jsdelivr\.net|cdnjs\./i);
    }
    expect(indexHtml).not.toContain('name="csp-nonce"');
    expect(indexHtml).not.toContain("__ANVIL_CSP_NONCE__");
    expect(indexHtml).toContain('rel="icon" type="image/png" href="/src/assets/anvil-bench.png"');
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

  it("meets WCAG 2.2 AA (>= 4.5:1) alpha-composited contrast across Vellum Drafting and Blueprint Night tokens (F11, R003)", () => {
    const light = parseCssThemeTokens(tokensCss, ':root[data-theme="light"]');
    const dark = parseCssThemeTokens(tokensCss, ':root[data-theme="dark"]');

    expect(light["--amber"].toLowerCase()).toBe("#8a5000");
    expect(dark["--mark-red"].toLowerCase()).toBe("#ff8075");

    const solidPairs: Array<[string, string, string]> = [
      ["Vellum ink on vellum ground", light["--ink"], light["--vellum"]],
      ["Vellum ink on plate", light["--ink"], light["--plate"]],
      ["Vellum muted on plate", light["--muted"], light["--plate"]],
      ["Vellum muted on plate-alt", light["--muted"], light["--plate-alt"]],
      ["Prussian ink on Prussian frame", light["--frame-ink"], light["--frame"]],
      ["Prussian muted on frame-2", light["--frame-muted"], light["--frame-2"]],
      ["Light primary button default", light["--primary-ink"], light["--primary-bg"]],
      [
        "Light primary button text on hover",
        light["--primary-ink"],
        light["--primary-hover-bg"],
      ],
      ["Light danger button default", light["--danger-ink"], light["--danger-bg"]],
      [
        "Light danger button text on hover",
        light["--danger-ink"],
        light["--danger-hover-bg"],
      ],
      ["Light code text on code-bg", light["--code-ink"], light["--code-bg"]],
      ["Blueprint Night ink on vellum", dark["--ink"], dark["--vellum"]],
      ["Blueprint Night ink on night plate", dark["--ink"], dark["--plate"]],
      ["Blueprint Night muted on night plate", dark["--muted"], dark["--plate"]],
      ["Blueprint Night muted on plate-alt", dark["--muted"], dark["--plate-alt"]],
      ["Blueprint Night frame ink on frame", dark["--frame-ink"], dark["--frame"]],
      ["Blueprint Night primary default", dark["--primary-ink"], dark["--primary-bg"]],
      [
        "Blueprint Night primary button text on hover",
        dark["--primary-ink"],
        dark["--primary-hover-bg"],
      ],
      ["Blueprint Night danger default", dark["--danger-ink"], dark["--danger-bg"]],
      [
        "Blueprint Night danger button text on hover",
        dark["--danger-ink"],
        dark["--danger-hover-bg"],
      ],
      ["Blueprint Night code text on code-bg", dark["--code-ink"], dark["--code-bg"]],
    ];

    for (const [label, fg, bg] of solidPairs) {
      expect(fg, `${label} fg token`).toMatch(/^#[0-9a-f]{6}$/i);
      expect(bg, `${label} bg token`).toMatch(/^#[0-9a-f]{6}$/i);
      expect(contrastRatio(fg, bg), label).toBeGreaterThanOrEqual(4.5);
    }

    // Alpha-composited translucent badges, chips, and inline alerts across all 3 surfaces in both themes
    const surfaces = ["--vellum", "--plate", "--plate-alt"] as const;
    const semanticPairs: Array<[string, string]> = [
      ["--mark-red", "--mark-red-bg"],
      ["--teal", "--teal-bg"],
      ["--amber", "--amber-bg"],
      ["--cobalt", "--cobalt-bg"],
    ];

    for (const [themeName, palette] of [
      ["Vellum Drafting", light],
      ["Blueprint Night", dark],
    ] as const) {
      for (const surfKey of surfaces) {
        const surfHex = palette[surfKey];
        for (const [fgKey, bgKey] of semanticPairs) {
          expect(
            contrastRatio(palette[fgKey], surfHex),
            `${themeName} ${fgKey} on ${surfKey}`
          ).toBeGreaterThanOrEqual(4.5);
          expect(
            contrastRatio(palette[fgKey], palette[bgKey], surfHex),
            `${themeName} ${fgKey} on composited ${bgKey} over ${surfKey}`
          ).toBeGreaterThanOrEqual(4.5);
        }
      }
    }

    // Verify closed mobile #nav-rail hides visually so off-screen items are unreachable
    expect(shellCss).toMatch(
      /@media \(max-width:\s*768px\)[\s\S]*?\.rail\s*\{[\s\S]*?visibility:\s*hidden;/
    );
    expect(shellCss).toMatch(
      /\.shell\.mobile-nav-open \.rail\s*\{[\s\S]*?visibility:\s*visible;/
    );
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
    const guestBanner = screen.getByTestId("guest-banner");
    expect(guestBanner.textContent).toContain("@bob's bench");

    // Collapse the rail and confirm nav buttons retain accessible names (F7)
    fireEvent.click(
      screen.getByRole("button", { name: "Collapse navigation rail" })
    );
    expect(screen.getByTestId("app-shell").className).toContain("rail-collapsed");
    expect(within(screen.getByLabelText("Primary navigation")).getByRole("button", { name: "Desktop" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Project chat" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Administration" })).toBeTruthy();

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
        initialWorkspace="swarm"
        slots={{ swarm: <textarea aria-label="Chat draft" />, active: <div>Desktop view</div> }}
      />
    );

    const draft = screen.getByLabelText("Chat draft");
    fireEvent.change(draft, { target: { value: "For this bench only" } });
    fireEvent.click(within(screen.getByLabelText("Primary navigation")).getByRole("button", { name: "Desktop" }));
    expect(draft.isConnected).toBe(true);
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
      expect(screen.queryByTestId("guest-banner")).toBeNull();
    });
    expect(screen.queryByLabelText("Chat draft")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Project chat" }));
    expect((screen.getByLabelText("Chat draft") as HTMLTextAreaElement).value).toBe("");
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

  function memberWorkspace() {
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

    return { session, bench, benches };
  }

  it.each([
    ["/", "ready", true, "chat"],
    ["/", "running", true, "chat"],
    ["/", "ready", false, "runtime"],
    ["/#active", "ready", true, "runtime"],
  ] as const)("opens %s for a %s bench with native chat %s in %s", (path, status, chat, expected) => {
    window.history.replaceState(null, "", path);
    const { session, bench, benches } = memberWorkspace();
    bench.status = status;
    bench.runtime.ui.capabilities.native_swarm_board = chat;
    render(
      <App skipBootstrap initialSession={session} initialBench={bench} initialBenches={benches}
        slots={{ active: <div>runtime</div>, swarm: <div>chat</div> }} />,
    );
    expect(screen.getByText(expected)).toBeTruthy();
    expect(screen.queryByText(expected === "chat" ? "runtime" : "chat")).toBeNull();
  });

  it("preserves the conversation, scroll, open thread, panel and unfinished answers across administration", async () => {
    const { session, bench, benches } = memberWorkspace();
    session.role = "admin";
    const coordinator = { name: "coordinator", roleId: "coordinator", roleTitle: "Coordinator",
      budget: { allowedProviders: ["anvil"], maxTokens: 10000 } };
    const question = "Which format?";
    const posts = [
      { seq: 1, from: "bob", requestId: "request", body: "Plan the report" },
      { seq: 2, from: "coordinator", requestId: "chat:1:coordinator:assignment", body: "Checking" },
      { seq: 3, from: "coordinator", requestId: "chat:2:coordinator:answer:repo", body: question },
    ].map(post => ({ ...post, at: 1735200000000 + post.seq, kind: "message", mentions: [] }));
    const fetchImpl: typeof fetch = async (input, init) => {
      const path = String(input).split("?")[0];
      if (path.endsWith("/me/swarms")) return Response.json({ agentChat: true, channelProjects: true,
        viewerId: "bench", swarms: [{ id: "general", members: [coordinator], posts }] });
      if (path.endsWith("/members")) return Response.json({ member: coordinator });
      if (path.endsWith("/project")) return Response.json(init?.method === "POST"
        ? [{ question, choices: ["Text", "PDF"], multiple: false }] : { projects: [] });
      if (path.endsWith("/board/events")) return new Response(new ReadableStream(), {
        headers: { "Content-Type": "text/event-stream" },
      });
      return Response.json({ approvals: [] });
    };
    vi.spyOn(globalThis, "fetch").mockImplementation(fetchImpl);
    render(<App skipBootstrap initialWorkspace="swarm" apiClient={new AnvilApiClient({ fetchImpl })}
      initialSession={session} initialBench={bench} initialBenches={benches} />);
    const reply = await screen.findByTestId("board-post-3");
    const open = (name: string | RegExp) => fireEvent.click(screen.getByRole("button", { name }));
    const draft = screen.getByLabelText("Board message");
    fireEvent.change(draft, { target: { value: "@coordinator\n\nAnother thought  " } });
    fireEvent.change(screen.getByLabelText("Post category"), { target: { value: "decision" } });
    open(/^Members/);
    fireEvent.click(within(reply).getByText(/Agent thread/));
    fireEvent.click(await within(reply).findByRole("button", { name: "Answer questions" }));
    fireEvent.click(await within(reply).findByRole("radio", { name: "PDF" }));
    const feed = screen.getByTestId("board-feed");
    Object.defineProperties(feed, { scrollHeight: { value: 900 }, clientHeight: { value: 400 } });
    feed.scrollTop = 135;
    fireEvent.scroll(feed);
    open("Administration links");
    open("Approvals");
    await screen.findByRole("heading", { name: "Router Approvals" });
    expect(screen.queryByRole("textbox", { name: "Board message" })).toBeNull();
    open("Project chat");
    expect(screen.getByRole("heading", { name: "#general" })).toBeTruthy();
    expect(screen.getByLabelText("Board message")).toBe(draft);
    expect((draft as HTMLTextAreaElement).value).toBe("@coordinator\n\nAnother thought  ");
    expect((screen.getByLabelText("Post category") as HTMLSelectElement).value).toBe("decision");
    expect(screen.getByTestId("board-feed").scrollTop).toBe(135);
    expect(screen.getByRole("button", { name: /^Members/ }).getAttribute("aria-expanded")).toBe("true");
    expect(reply.querySelector("details")?.open).toBe(true);
    expect(within(reply).getByRole("radio", { name: "PDF", checked: true })).toBeTruthy();
  });

  it("keeps drafts and the last admin view until the session changes", async () => {
    const { session, bench, benches } = memberWorkspace();
    session.role = "admin";
    const client = new AnvilApiClient({ fetchImpl: async url => Response.json(
      String(url).endsWith("/me/session") ? { ...session, role: "member" } : { approvals: [] }
    ) });
    render(<App skipBootstrap initialWorkspace="swarm" apiClient={client} initialSession={session}
      initialBench={bench} initialBenches={benches} slots={{ swarm: <textarea aria-label="Draft" /> }} />);
    const draft = screen.getByLabelText("Draft");
    fireEvent.change(draft, { target: { value: "unsent" } });
    const open = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
    open("Administration links");
    open("Approvals");
    expect(screen.queryByRole("textbox", { name: "Draft" })).toBeNull();
    await screen.findByRole("heading", { name: "Router Approvals" });
    open("Project chat");
    expect(screen.getByDisplayValue("unsent")).toBe(draft);
    open("Administration");
    await screen.findByRole("heading", { name: "Router Approvals" });
    await act(async () => {
      await expect(client.forBench(bench.sandbox_id).getSession()).rejects.toMatchObject({ status: 401 });
    });
    expect(draft.isConnected).toBe(false);
    expect(screen.queryByRole("button", { name: "Administration" })).toBeNull();
  });

  it("does not offer platform actions in a chat-only session", () => {
    const { session, bench, benches } = memberWorkspace();
    bench.role = "admin";
    render(<App skipBootstrap chatOnly initialBenches={benches} initialSession={session} initialBench={bench}
      initialWorkspace="admin" slots={{ swarm: <div>Channel</div> }} />);
    expect(screen.getByText("Channel")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Desktop|Administration|My tools/ })).toBeNull();
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    expect(screen.getByRole("option", { name: /Project chat/ })).toBeTruthy();
    expect(screen.queryByRole("option", { name: /My Bench|Sign out|Administration/ })).toBeNull();
  });

  it("hides admin console for members, toggles data-theme, and mounts pluggable App slots", () => {
    const { session, bench, benches } = memberWorkspace();
    window.history.replaceState(null, "", "/#active");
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
      screen.queryByRole("button", { name: "Administration" })
    ).toBeNull();

    fireEvent.click(
      screen.getByRole("button", { name: /Switch to Blueprint Night theme/i })
    );
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(screen.getByTestId("slot-active").textContent).toContain("(dark)");

    fireEvent.click(screen.getByRole("button", { name: "Project chat" }));
    expect(screen.getByTestId("slot-swarm")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Benches & Invites" }));
    expect(screen.getByTestId("slot-benches")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "My tools" }));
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
          initialBench={makeBench("https://pinned-rt.example.test/_runtime/")}
        />
      );
      const iframe = document.querySelector<HTMLIFrameElement>("iframe.ab-iframe");
      expect(iframe).not.toBeNull();
      expect(iframe?.src).toBe("https://pinned-rt.example.test/_runtime/");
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

    render(<OperatorConsole context={ctx} page="users" />);
    expect(screen.getByTestId("operator-console-denied")).toBeTruthy();
    expect(screen.getByText("403 Forbidden")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Return to Active Bench" })
    );
    expect(navigate).toHaveBeenCalledWith("active");
  });

  it("sets inert on closed mobile #nav-rail, exposes combobox ARIA on Cmd+K, and manages #identity-menu keyboard focus (R003)", () => {
    const originalMatchMedia = window.matchMedia;
    const listeners = new Set<() => void>();
    const mql = {
      matches: true,
      media: "(max-width: 768px)",
      onchange: null,
      addEventListener: (_type: string, cb: () => void) => listeners.add(cb),
      removeEventListener: (_type: string, cb: () => void) => listeners.delete(cb),
      addListener: (cb: () => void) => listeners.add(cb),
      removeListener: (cb: () => void) => listeners.delete(cb),
      dispatchEvent: () => true,
    } as unknown as MediaQueryList;
    window.matchMedia = vi.fn(() => mql);

    try {
      render(
        <Shell
          workspace="active"
          onWorkspaceChange={vi.fn()}
          theme="light"
          onToggleTheme={vi.fn()}
          username="alice"
          role="admin"
          activeBenchLabel="@alice"
          activeBenchStatus="Ready"
          activeRuntimeName="Pi Roam 1.11.0"
          isGuestSession={false}
          benches={[
            {
              sandboxId: "sbx-alice",
              ownerLabel: "@alice",
              label: "My Bench",
              status: "Ready",
              isOwn: true,
            },
          ]}
          signedOut={false}
          onSignOut={vi.fn()}
          onSignInAgain={vi.fn()}
        >
          <div>Content</div>
        </Shell>
      );

      // 1. Mobile #nav-rail is inert & aria-hidden while closed, interactive when opened, and returns focus on Escape
      const navRail = document.getElementById("nav-rail");
      expect(navRail).not.toBeNull();
      expect(navRail?.hasAttribute("inert")).toBe(true);
      expect(navRail?.getAttribute("aria-hidden")).toBe("true");

      const mobileMenuBtn = screen.getByRole("button", {
        name: "Open navigation menu",
      });
      fireEvent.click(mobileMenuBtn);
      expect(navRail?.hasAttribute("inert")).toBe(false);
      expect(navRail?.getAttribute("aria-hidden")).toBeNull();

      fireEvent.keyDown(window, { key: "Escape" });
      expect(navRail?.hasAttribute("inert")).toBe(true);
      expect(document.activeElement).toBe(mobileMenuBtn);

      // 2. Cmd+K palette combobox ARIA (role="combobox", aria-expanded, aria-controls, aria-activedescendant)
      fireEvent.keyDown(window, { key: "k", metaKey: true });
      const combobox = screen.getByRole("combobox");
      expect(combobox.getAttribute("aria-expanded")).toBe("true");
      const listboxId = combobox.getAttribute("aria-controls");
      expect(listboxId).toBeTruthy();
      const listbox = document.getElementById(listboxId!);
      expect(listbox?.getAttribute("role")).toBe("listbox");

      const options = Array.from(
        listbox!.querySelectorAll<HTMLElement>('[role="option"]')
      );
      expect(options.length).toBeGreaterThan(2);
      expect(combobox.getAttribute("aria-activedescendant")).toBe(options[0].id);
      expect(options[0].getAttribute("aria-selected")).toBe("true");

      fireEvent.keyDown(combobox, { key: "ArrowDown" });
      expect(combobox.getAttribute("aria-activedescendant")).toBe(options[1].id);
      expect(options[1].getAttribute("aria-selected")).toBe("true");

      fireEvent.keyDown(combobox, { key: "End" });
      const lastOpt = options[options.length - 1];
      expect(combobox.getAttribute("aria-activedescendant")).toBe(lastOpt.id);

      fireEvent.keyDown(combobox, { key: "Home" });
      expect(combobox.getAttribute("aria-activedescendant")).toBe(options[0].id);

      fireEvent.keyDown(combobox, { key: "Escape" });
      expect(combobox.getAttribute("aria-expanded")).toBe("false");

      // 3. #identity-menu Escape focus return & ArrowDown/ArrowUp/Home/End navigation
      const identityTrigger = screen.getByRole("button", {
        name: /Admin @alice/i,
      });
      fireEvent.click(identityTrigger);
      const menu = document.getElementById("identity-menu");
      expect(menu).not.toBeNull();
      const menuItems = Array.from(
        menu!.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')
      );
      expect(menuItems).toHaveLength(3);
      expect(document.activeElement).toBe(menuItems[0]);

      fireEvent.keyDown(menu!, { key: "ArrowDown" });
      expect(document.activeElement).toBe(menuItems[1]);

      fireEvent.keyDown(menu!, { key: "End" });
      expect(document.activeElement).toBe(menuItems[2]);

      fireEvent.keyDown(menu!, { key: "Home" });
      expect(document.activeElement).toBe(menuItems[0]);

      fireEvent.keyDown(menu!, { key: "ArrowUp" });
      expect(document.activeElement).toBe(menuItems[2]);

      fireEvent.keyDown(menu!, { key: "Escape" });
      expect(document.getElementById("identity-menu")).toBeNull();
      expect(document.activeElement).toBe(identityTrigger);
    } finally {
      window.matchMedia = originalMatchMedia;
    }
  });

  it("resolves pathname routes (/operator, /swarm, /benches, /capabilities, /active) cleanly (R003)", () => {
    expect(parseWorkspacePath("/operator")).toBe("admin");
    expect(parseWorkspacePath("/admin")).toBe("admin");
    expect(parseWorkspacePath("/swarm")).toBe("swarm");
    expect(parseWorkspacePath("/benches")).toBe("benches");
    expect(parseWorkspacePath("/capabilities")).toBe("capabilities");
    expect(parseWorkspacePath("/active")).toBe("active");
    expect(parseWorkspacePath("/bench")).toBe("active");
    expect(parseWorkspacePath("/unknown")).toBeNull();

    const adminSession: SessionResponse = {
      principal: "human:" + "a".repeat(64),
      username: "alice",
      role: "admin",
      csrf_token: "csrf1.a.sig",
      expires_at: "2026-12-27T00:00:00Z",
    };

    window.history.replaceState(null, "", "/operator");
    const { unmount } = render(
      <App
        skipBootstrap={true}
        initialSession={adminSession}
        slots={{
          admin: <div data-testid="path-operator-slot">Operator Route</div>,
          swarm: <div data-testid="path-swarm-slot">Swarm Route</div>,
        }}
      />
    );
    expect(screen.getByTestId("path-operator-slot")).toBeTruthy();
    unmount();

    window.history.replaceState(null, "", "/swarm");
    render(
      <App
        skipBootstrap={true}
        initialSession={adminSession}
        slots={{
          admin: <div data-testid="path-operator-slot">Operator Route</div>,
          swarm: <div data-testid="path-swarm-slot">Swarm Route</div>,
        }}
      />
    );
    expect(screen.getByTestId("path-swarm-slot")).toBeTruthy();
  });

  it("switches benches in-shell over ?bench_id= staying on /#active, wires live badges/linkedPrd, and calls POST /api/v1/me/signout (R003)", async () => {
    const requestedUrls: string[] = [];
    let signOutCalled = false;
    let returnDefault = true;
    const principal = "human:" + "a".repeat(64);
    rememberBench(principal, "sbx-bob");

    const makeBench = (sandboxId: string, owner: string): BenchResponse => ({
      principal: "human:" + "a".repeat(64),
      username: owner,
      role: "admin",
      track: sandboxId === "sbx-alice" ? "operator" : "guest",
      sandbox_id: sandboxId,
      status: "Ready",
      open_url: "https://bench.example.test/",
      storage: {
        used_bytes: 2 * 1024 * 1024 * 1024,
        limit_bytes: 16 * 1024 * 1024 * 1024,
        used_inodes: 15000,
        limit_inodes: 524288,
      },
      runtime: {
        adapter: "pi-roam",
        version: "1.11.0",
        image_current: true,
        toolchains: ["Go", "Node"],
        ui: {
          adapter: "pi-roam",
          display_name: "Pi Roam",
          version: "1.11.0",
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
    });

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      requestedUrls.push(`${method} ${url}`);

      if (url === "/api/v1/me/session") {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "admin",
            csrf_token: "csrf1.alice.live",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/me/bench") {
        return new Response(JSON.stringify(makeBench("sbx-alice", "alice")), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "/api/v1/me/bench?bench_id=sbx-bob") {
        return new Response(JSON.stringify(returnDefault ? makeBench("sbx-alice", "alice") : makeBench("sbx-bob", "bob")), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "/api/v1/me/benches") {
        return new Response(
          JSON.stringify({
            active_sandbox_id: "sbx-alice",
            owned: [
              {
                sandbox_id: "sbx-alice",
                owner_principal: "human:" + "a".repeat(64),
                owner_username: "alice",
                track: "operator",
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
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/admin/approvals") {
        return new Response(
          JSON.stringify({
            approvals: [
              { approval_id: "a1", status: "pending" },
              { approval_id: "a2", status: "pending" },
              { approval_id: "a3", status: "approved" },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("/api/v1/me/swarms")) {
        return new Response(
          JSON.stringify({
            swarms: [
              { id: "swm-1", status: "active" },
              { id: "swm-2", status: "active" },
              { id: "swm-3", status: "completed" },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("/api/v1/me/state/prds")) {
        return new Response(
          JSON.stringify({
            prds: [{ ref: { prd_id: "PRD-bench-web-integration-e2e" } }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("/_anvil/switch/sbx-bob")) {
        return new Response("<html>ok</html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        });
      }
      if (url === "/api/v1/me/signout" && method === "POST") {
        expect(new Headers(init?.headers).get(CSRF_HEADER_NAME)).toBe(
          "csrf1.alice.live"
        );
        signOutCalled = true;
        return new Response(JSON.stringify({ signed_out: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    render(
      <App
        apiClient={client}
        slots={{
          active: (ctx) => (
            <div data-testid="in-shell-active">
              bench={ctx.activeBenchId} prd={ctx.linkedPrd ?? "none"}
            </div>
          ),
        }}
      />
    );

    // Wait for live badges + linkedPrd hydration
    await waitFor(() => {
      expect(screen.getByTestId("in-shell-active").textContent).toContain(
        "prd=PRD-bench-web-integration-e2e"
      );
      const adminBtn = screen.getByRole("button", { name: "Open 2 pending approvals" });
      expect(adminBtn.textContent).toContain("2");
      const swarmBtn = screen.getByRole("button", { name: "Project chat" });
      expect(swarmBtn.textContent).toContain("2");
    });

    // A stale saved bench can return the default bench. Never prime the wrong runtime.
    expect(requestedUrls).toContain("GET /api/v1/me/bench?bench_id=sbx-bob");
    expect(requestedUrls.some(url => url.includes("/_anvil/switch/"))).toBe(false);
    expect(screen.getByTestId("in-shell-active").textContent).toContain("bench=sbx-alice");
    expect(lastLocation(principal).bench).toBe("sbx-alice");
    returnDefault = false;

    // Switch bench in-shell via Cmd+K (no onSwitchBench override)
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.click(screen.getByRole("option", { name: /@bob · bob's Bench/i }));

    await waitFor(() => {
      expect(screen.getByTestId("in-shell-active").textContent).toContain(
        "bench=sbx-bob"
      );
      expect(screen.getByTestId("guest-banner")).toBeTruthy();
    });
    expect(window.location.hash).toBe("#active");
    expect(requestedUrls).toContain("GET /api/v1/me/bench?bench_id=sbx-bob");

    // Sign out hits POST /api/v1/me/signout and terminates local session
    fireEvent.click(screen.getByRole("button", { name: /Admin @alice/i }));
    fireEvent.click(
      screen.getByRole("menuitem", { name: "Sign out of Anvil Bench" })
    );

    await waitFor(() => {
      expect(signOutCalled).toBe(true);
      expect(screen.getByTestId("signed-out-screen")).toBeTruthy();
    });
    expect(client.getCsrfToken()).toBeNull();

    // Validate logout URL guard
    expect(isSafeLogoutUrl("/logout")).toBe("/logout");
    expect(isSafeLogoutUrl("https://auth.example.test/logout")).toBe(
      "https://auth.example.test/logout"
    );
    expect(isSafeLogoutUrl("javascript:alert(1)")).toBeNull();
    expect(isSafeLogoutUrl("http://insecure.example.test/logout")).toBeNull();
    expect(isSafeLogoutUrl("//evil.example.test/logout")).toBeNull();
    expect(isSafeLogoutUrl("https://user:pass@evil.example.test/logout")).toBeNull();
  });

  it("aborts in-shell bench switch on primeSwitchTarget 502 or network failure without split-brain (F1)", async () => {
    let switchMode: "502" | "network" = "502";
    const makeBench = (sandboxId: string, owner: string): BenchResponse => ({
      principal: "human:" + "a".repeat(64),
      username: owner,
      role: "member",
      track: "guest",
      sandbox_id: sandboxId,
      status: "Ready",
      open_url: "https://bench.example.test/",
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
    });

    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url === "/api/v1/me/bench?bench_id=sbx-bob") {
        return new Response(JSON.stringify(makeBench("sbx-bob", "bob")), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.startsWith("/_anvil/switch/sbx-bob")) {
        if (switchMode === "502") {
          return new Response(
            JSON.stringify({ error: "backend_unavailable" }),
            { status: 502, headers: { "Content-Type": "application/json" } }
          );
        }
        throw new TypeError("Failed to fetch");
      }
      return new Response("{}", { status: 404 });
    });

    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    const session: SessionResponse = {
      principal: "human:" + "a".repeat(64),
      username: "alice",
      role: "member",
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
          track: "guest",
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
        apiClient={client}
        skipBootstrap={true}
        initialSession={session}
        initialBench={makeBench("sbx-alice", "alice")}
        initialBenches={benches}
        slots={{
          active: (ctx) => (
            <div data-testid="active-id">{ctx.activeBenchId}</div>
          ),
        }}
      />
    );

    // 502 from bench-proxy aborts switch and keeps activeBenchId on sbx-alice
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.click(screen.getByRole("option", { name: /@bob · bob's Bench/i }));
    await waitFor(() => {
      expect(screen.getByText(/unexpected control-plane error/i)).toBeTruthy();
    });
    expect(screen.getByTestId("active-id").textContent).toBe("sbx-alice");
    expect(screen.queryByTestId("guest-banner")).toBeNull();

    // Network failure from bench-proxy also aborts switch without split-brain
    switchMode = "network";
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.click(screen.getByRole("option", { name: /@bob · bob's Bench/i }));
    await waitFor(() => {
      expect(
        screen.getByText(/Unable to reach Anvil Bench to switch/i)
      ).toBeTruthy();
    });
    expect(screen.getByTestId("active-id").textContent).toBe("sbx-alice");
    expect(screen.queryByTestId("guest-banner")).toBeNull();
  });

  it("resets swarm/conflict badges and scopes StatePanel and benchEventsUrl with ?bench_id= after in-shell switch (F2, F3)", async () => {
    const requestedUrls: string[] = [];
    const makeBench = (sandboxId: string, owner: string): BenchResponse => ({
      principal: "human:" + "a".repeat(64),
      username: owner,
      role: "member",
      track: "guest",
      sandbox_id: sandboxId,
      status: "Ready",
      open_url: "https://bench.example.test/",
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
    });

    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url === "/api/v1/me/session") {
        return new Response(
          JSON.stringify({
            principal: "human:" + "a".repeat(64),
            username: "alice",
            role: "member",
            csrf_token: "csrf1.scoped.sig",
            expires_at: "2026-12-27T00:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/me/bench") {
        return new Response(JSON.stringify(makeBench("sbx-alice", "alice")), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "/api/v1/me/bench?bench_id=sbx-bob") {
        return new Response(JSON.stringify(makeBench("sbx-bob", "bob")), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "/api/v1/me/benches") {
        return new Response(
          JSON.stringify({
            active_sandbox_id: "sbx-alice",
            owned: [
              {
                sandbox_id: "sbx-alice",
                owner_principal: "human:" + "a".repeat(64),
                owner_username: "alice",
                track: "guest",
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
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/me/swarms?bench_id=sbx-alice") {
        return new Response(
          JSON.stringify({
            swarms: [
              { id: "swm-a1", status: "active" },
              { id: "swm-a2", status: "active" },
              { id: "swm-a3", status: "active" },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/me/swarms?bench_id=sbx-bob") {
        return new Response(JSON.stringify({ swarms: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url === "/api/v1/me/state/prds?bench_id=sbx-alice") {
        return new Response(
          JSON.stringify({ prds: [{ id: "PRD-alice", revision: 1 }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/me/state/prds?bench_id=sbx-bob") {
        return new Response(
          JSON.stringify({ prds: [{ id: "PRD-bob", revision: 2 }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/me/state/tasks?prd=PRD-bob&bench_id=sbx-bob") {
        return new Response(JSON.stringify({ tasks: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      // 404 on /_anvil/switch/* simulates standalone bench-api without bench-proxy
      return new Response("{}", { status: 404 });
    });

    // Direct unit check on createBenchScopedApi shared CSRF + default ?bench_id=
    const client = new AnvilApiClient({ fetchImpl: mockFetch });
    const bobScoped = createBenchScopedApi(client, "sbx-bob");
    expect(bobScoped.benchEventsUrl()).toBe(
      "/api/v1/me/bench/events?bench_id=sbx-bob"
    );
    expect(bobScoped.swarmBoardEventsUrl("swm-9")).toBe(
      "/api/v1/me/swarms/swm-9/board/events?bench_id=sbx-bob"
    );
    bobScoped.setCsrfToken("csrf1.shared.token");
    expect(client.getCsrfToken()).toBe("csrf1.shared.token");
    client.clearCsrfToken();
    expect(bobScoped.getCsrfToken()).toBeNull();

    // Full <App> check: switch from sbx-alice (3 swarms) -> sbx-bob (0 swarms),
    // verify badge clears and StatePanel drawer + ctx.api.benchEventsUrl() carry ?bench_id=sbx-bob
    render(
      <App
        apiClient={client}
        allowedRuntimeOrigins={["https://bench.example.test"]}
      />
    );

    const getNavSwarmBtn = () =>
      within(document.getElementById("nav-rail")!).getByRole("button", {
        name: "Project chat",
      });

    await waitFor(() => {
      expect(getNavSwarmBtn().textContent).toContain("3");
    });

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    fireEvent.click(screen.getByRole("option", { name: /@bob · bob's Bench/i }));

    await waitFor(() => {
      expect(screen.getByTestId("guest-banner")).toBeTruthy();
      expect(getNavSwarmBtn().textContent).not.toContain("3");
    });

    // Open ActiveBench State & Swarm drawer to mount StatePanel for sbx-bob
    fireEvent.click(
      screen.getByRole("button", { name: /State & Swarm/i, expanded: false })
    );

    await waitFor(() => {
      expect(requestedUrls).toContain("/api/v1/me/state/prds?bench_id=sbx-bob");
      expect(requestedUrls).toContain(
        "/api/v1/me/state/tasks?prd=PRD-bob&bench_id=sbx-bob"
      );
    });
  });
});
