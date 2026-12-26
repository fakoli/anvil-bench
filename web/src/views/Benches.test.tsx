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
import {
  AnvilApiClient,
  ApiError,
  type BenchResponse,
  type BenchesResponse,
  type InviteRecord,
  type SessionResponse,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import { Benches, isSafeJoinPath } from "./Benches";

const GIB = 1024 * 1024 * 1024;

function makeSession(): SessionResponse {
  return {
    principal: "human:" + "a".repeat(64),
    username: "alice",
    role: "member",
    csrf_token: "csrf1.test.sig",
    expires_at: "2026-12-27T00:00:00Z",
  };
}

function makeBench(overrides: Partial<BenchResponse> = {}): BenchResponse {
  return {
    principal: "human:" + "a".repeat(64),
    username: "alice",
    role: "member",
    track: "guest",
    sandbox_id: "sbx-alice",
    status: "ready",
    open_url: "https://runtime.bench.example.test/",
    storage: {
      used_bytes: Math.round(4.2 * GIB),
      limit_bytes: 16 * GIB,
      used_inodes: 48_200,
      limit_inodes: 524_288,
    },
    runtime: {
      adapter: "hermes",
      version: "2.0.0",
      image_current: true,
      toolchains: ["go 1.24", "rust 1.86", "node 22", "python 3.13"],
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

function makeBenches(overrides: Partial<BenchesResponse> = {}): BenchesResponse {
  return {
    active_sandbox_id: "sbx-alice",
    owned: [
      {
        sandbox_id: "sbx-alice",
        owner_principal: "human:" + "a".repeat(64),
        owner_username: "alice",
        track: "guest",
        status: "ready",
        relationship: "owner",
        switch_path: "/_anvil/mine",
        storage: {
          used_bytes: Math.round(4.2 * GIB),
          limit_bytes: 16 * GIB,
          used_inodes: 48_200,
          limit_inodes: 524_288,
        },
        toolchains: ["go 1.24", "rust 1.86", "node 22", "python 3.13"],
      },
    ],
    invited: [
      {
        sandbox_id: "sbx-bob",
        owner_principal: "human:" + "b".repeat(64),
        owner_username: "bob",
        track: "guest",
        status: "ready",
        relationship: "collaborator",
        switch_path: "/_anvil/switch/sbx-bob",
        storage: {
          used_bytes: Math.round(13.0 * GIB),
          limit_bytes: 16 * GIB,
          used_inodes: 480_000,
          limit_inodes: 524_288,
        },
        toolchains: ["go 1.24", "zig 0.14"],
      },
    ],
    invites: [
      {
        invite_id: "inv-existing",
        sandbox_id: "sbx-alice",
        join_path: "/_anvil/join/tok-existing-1",
        label: "Existing pairing",
        created_at: "2026-12-26T10:00:00Z",
        expires_at: "2026-12-27T10:00:00Z",
        max_uses: 3,
        uses: 1,
      },
    ],
    ...overrides,
  };
}

function makeContext(
  overrides: Partial<WorkspaceSlotContext> = {}
): WorkspaceSlotContext {
  const api = new AnvilApiClient({
    fetchImpl: vi.fn(async () => new Response("{}", { status: 200 })),
  });
  return {
    api,
    session: makeSession(),
    bench: makeBench(),
    benches: makeBenches(),
    activeBenchId: "sbx-alice",
    theme: "light",
    navigate: vi.fn(),
    selectBench: vi.fn(async () => true),
    refreshBench: vi.fn(async () => {}),
    notify: vi.fn(),
    ...overrides,
  };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Benches & Invites workspace (T504)", () => {
  it("renders 16 GiB storage & 524k inode meters, severity thresholds, and toolchain chips", () => {
    const context = makeContext();
    render(<Benches context={context} />);

    // Owned bench storage (4.2 / 16 GiB -> 26%) and inode (48.2k / 524k -> 9%) meters
    const aliceVolumeBar = screen.getByRole("progressbar", {
      name: /@alice's bench volume storage usage/i,
    });
    expect(aliceVolumeBar.getAttribute("aria-valuenow")).toBe("26");
    expect(aliceVolumeBar.className).toBe("meter");

    const aliceInodeBar = screen.getByRole("progressbar", {
      name: /@alice's bench inode usage/i,
    });
    expect(aliceInodeBar.getAttribute("aria-valuenow")).toBe("9");
    expect(aliceInodeBar.className).toBe("meter");

    expect(screen.getByText(/4\.2 GiB \/ 16 GiB/)).toBeTruthy();
    expect(screen.getByText(/48\.2k \/ 524k inodes/)).toBeTruthy();

    // Collaborator bench warning (>= 75% -> .warn) and danger (>= 90% -> .danger) thresholds
    const bobVolumeBar = screen.getByRole("progressbar", {
      name: /@bob's bench volume storage usage/i,
    });
    expect(bobVolumeBar.getAttribute("aria-valuenow")).toBe("81");
    expect(bobVolumeBar.className).toContain("warn");

    const bobInodeBar = screen.getByRole("progressbar", {
      name: /@bob's bench inode usage/i,
    });
    expect(bobInodeBar.getAttribute("aria-valuenow")).toBe("92");
    expect(bobInodeBar.className).toContain("danger");

    // Toolchain chips and dynamic runtime label (never hardcoded to Pi Roam)
    const aliceToolchains = screen.getByRole("list", {
      name: /installed toolchains/i,
    });
    expect(within(aliceToolchains).getByText("go 1.24")).toBeTruthy();
    expect(within(aliceToolchains).getByText("rust 1.86")).toBeTruthy();
    expect(within(aliceToolchains).getByText("node 22")).toBeTruthy();
    expect(within(aliceToolchains).getByText("python 3.13")).toBeTruthy();
    expect(screen.getByText(/Runtime: Hermes Runtime 2\.0\.0/)).toBeTruthy();
  });

  it("strictly validates /_anvil/join/ paths and rejects unsafe schemes or traversal", () => {
    expect(isSafeJoinPath("/_anvil/join/tok-abc_123.XYZ")).toBe(true);
    expect(isSafeJoinPath("//evil.example.test/_anvil/join/tok-1")).toBe(false);
    expect(isSafeJoinPath("javascript:alert(1)")).toBe(false);
    expect(isSafeJoinPath("https://bench.example.test/_anvil/join/tok-1")).toBe(
      false
    );
    expect(isSafeJoinPath("/_anvil/join/")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/../../etc/passwd")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/a\\b")).toBe(false);
  });

  it("creates an invite via <dialog>, displays & copies /_anvil/join/ path, and revokes via <dialog>", async () => {
    const createdInvite: InviteRecord = {
      invite_id: "inv-new-42",
      sandbox_id: "sbx-alice",
      join_path: "/_anvil/join/tok-fresh-42",
      label: "Design review",
      created_at: "2026-12-26T12:00:00Z",
      expires_at: "2026-12-27T12:00:00Z",
      max_uses: 2,
      uses: 0,
    };

    const context = makeContext();
    const createSpy = vi
      .spyOn(context.api, "createInvite")
      .mockResolvedValue(createdInvite);
    const revokeSpy = vi
      .spyOn(context.api, "revokeInvite")
      .mockResolvedValue(undefined);

    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(<Benches context={context} />);

    // Open Create Invite <dialog>
    fireEvent.click(
      screen.getByRole("button", { name: /^create invite link$/i })
    );

    const createDialog = screen.getByRole("dialog", {
      name: /create invite link/i,
    });
    expect(createDialog.hasAttribute("open")).toBe(true);

    fireEvent.change(within(createDialog).getByLabelText(/label/i), {
      target: { value: "Design review" },
    });
    fireEvent.change(within(createDialog).getByLabelText(/expires after/i), {
      target: { value: "3600" },
    });
    fireEvent.change(within(createDialog).getByLabelText(/max uses/i), {
      target: { value: "2" },
    });

    fireEvent.click(
      within(createDialog).getByRole("button", { name: /create link/i })
    );

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith({
        label: "Design review",
        ttl_seconds: 3600,
        max_uses: 2,
      });
    });

    // Newly created copyable /_anvil/join/... path shown inside dialog and table
    expect(
      within(createDialog).getByText("/_anvil/join/tok-fresh-42")
    ).toBeTruthy();

    fireEvent.click(
      within(createDialog).getByRole("button", { name: /copy path/i })
    );
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith("/_anvil/join/tok-fresh-42");
    });

    fireEvent.click(within(createDialog).getByRole("button", { name: /done/i }));
    expect(createDialog.hasAttribute("open")).toBe(false);

    // Table shows both new and existing invites
    expect(screen.getByText("/_anvil/join/tok-fresh-42")).toBeTruthy();
    expect(screen.getByText("/_anvil/join/tok-existing-1")).toBeTruthy();

    // Revoke requires <dialog> confirmation before calling DELETE
    fireEvent.click(
      screen.getByRole("button", {
        name: /revoke invite link for design review/i,
      })
    );
    expect(revokeSpy).not.toHaveBeenCalled();

    const revokeDialog = screen.getByRole("dialog", {
      name: /revoke invite link/i,
    });
    expect(revokeDialog.hasAttribute("open")).toBe(true);
    expect(
      within(revokeDialog).getByText("/_anvil/join/tok-fresh-42")
    ).toBeTruthy();

    fireEvent.click(
      within(revokeDialog).getByRole("button", { name: /^revoke invite$/i })
    );

    await waitFor(() => {
      expect(revokeSpy).toHaveBeenCalledWith("inv-new-42");
    });

    await waitFor(() => {
      expect(screen.queryByText("/_anvil/join/tok-fresh-42")).toBeNull();
    });
    expect(screen.getByText("/_anvil/join/tok-existing-1")).toBeTruthy();
  });

  it("shows safe manual-copy fallback when clipboard API is unavailable", async () => {
    const context = makeContext();
    Object.defineProperty(navigator, "clipboard", {
      value: undefined,
      configurable: true,
    });

    render(<Benches context={context} />);

    fireEvent.click(
      screen.getByRole("button", {
        name: /copy invite link for existing pairing/i,
      })
    );

    await waitFor(() => {
      expect(
        screen.getByText(/clipboard access is unavailable/i)
      ).toBeTruthy();
    });
  });

  it("renders actionable empty states when there are zero invited benches and zero active invites", () => {
    const context = makeContext({
      benches: makeBenches({
        invited: [],
        invites: [],
      }),
    });

    render(<Benches context={context} />);

    expect(
      screen.getByText(/no collaborator benches shared yet/i)
    ).toBeTruthy();
    expect(screen.getByText(/no active invite links/i)).toBeTruthy();

    // Empty state CTA opens the Create Invite dialog
    const emptyInvitesSection = screen
      .getByRole("heading", { name: /^active invite links$/i })
      .closest("section");
    expect(emptyInvitesSection).not.toBeNull();
    fireEvent.click(
      within(emptyInvitesSection as HTMLElement).getByRole("button", {
        name: /create invite link/i,
      })
    );
    expect(
      screen.getByRole("dialog", { name: /create invite link/i }).hasAttribute(
        "open"
      )
    ).toBe(true);
  });

  it("shows scoped per-card pending state and surfaces 403 unauthorized switch errors without navigating away", async () => {
    let rejectSwitch!: (err: unknown) => void;
    const pendingSwitch = new Promise<boolean>((_resolve, reject) => {
      rejectSwitch = reject;
    });

    const selectBench = vi.fn(() => pendingSwitch);
    const navigate = vi.fn();
    const context = makeContext({
      selectBench,
      navigate,
      benches: makeBenches({
        invited: [
          {
            sandbox_id: "sbx-bob",
            owner_principal: "human:" + "b".repeat(64),
            owner_username: "bob",
            track: "guest",
            status: "ready",
            relationship: "collaborator",
            switch_path: "/_anvil/switch/sbx-bob",
          },
          {
            sandbox_id: "sbx-carol",
            owner_principal: "human:" + "c".repeat(64),
            owner_username: "carol",
            track: "guest",
            status: "ready",
            relationship: "collaborator",
            switch_path: "/_anvil/switch/sbx-carol",
          },
        ],
      }),
    });

    render(<Benches context={context} />);

    const bobSwitchBtn = screen.getByRole("button", {
      name: /switch to @bob's bench/i,
    });
    const carolSwitchBtn = screen.getByRole("button", {
      name: /switch to @carol's bench/i,
    });

    fireEvent.click(bobSwitchBtn);

    // Scoped per-card pending state: @bob button busy/disabled while @carol remains interactive
    expect(bobSwitchBtn.getAttribute("aria-busy")).toBe("true");
    expect((bobSwitchBtn as HTMLButtonElement).disabled).toBe(true);
    expect((carolSwitchBtn as HTMLButtonElement).disabled).toBe(false);

    // Reject with 403 unauthorized error
    rejectSwitch(
      new ApiError(
        403,
        "forbidden",
        "You do not have permission to perform this action."
      )
    );

    await waitFor(() => {
      expect(
        screen.getByText(/you do not have permission to perform this action/i)
      ).toBeTruthy();
    });

    // Must NOT navigate away on unauthorized switch error
    expect(navigate).not.toHaveBeenCalled();
    expect((bobSwitchBtn as HTMLButtonElement).disabled).toBe(false);
  });

  it("renders a plain-language 503 recovery card when loading benches fails", async () => {
    const context = makeContext({
      bench: null,
      benches: null,
    });
    vi.spyOn(context.api, "listMyBenches").mockRejectedValue(
      new ApiError(
        503,
        "backend_unavailable",
        "The bench control service is temporarily unavailable. Your workspace volume is safe; retry in a moment."
      )
    );

    render(<Benches context={context} />);

    await waitFor(() => {
      expect(
        screen.getByText(/bench inventory temporarily unavailable/i)
      ).toBeTruthy();
    });
    expect(screen.getByText("HTTP 503")).toBeTruthy();
    expect(
      screen.getByText(/your workspace volume is safe; retry in a moment/i)
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: /^retry$/i })).toBeTruthy();
  });

  it("uses Vellum Drafting tokens and zero external CDNs in Benches.css", () => {
    const cssPath = resolve(import.meta.dirname, "Benches.css");
    const css = readFileSync(cssPath, "utf8");
    expect(css).toContain("var(--plate)");
    expect(css).toContain("var(--hair-strong)");
    expect(css).toContain("var(--amber)");
    expect(css).toContain("var(--mark-red)");
    expect(css).not.toMatch(/https?:\/\//i);
  });
});
