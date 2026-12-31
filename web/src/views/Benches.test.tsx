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
import { ChannelAccess } from "./ChannelAccess";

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
    open_url: "https://bench.example.test/_runtime/",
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
        join_path: "/_anvil/join/sbx-alice/tok-existing-1",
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

describe("Channel invitations", () => {
  it.each(["admin", "member"] as const)("offers member suggestions only to admins and accepts a username as %s", async role => {
    const context = makeContext({ session: { ...makeSession(), role } });
    const user = { principal: "bob", username: "bob", role: "member" as const,
      disabled: false, email: "", created_at: "", grants: ["bench:member"] };
    const search = vi.spyOn(context.api, "listAdminUsers").mockResolvedValue({ users: [
      user, { ...user, username: "alice" }, { ...user, username: "disabled", disabled: true },
      { ...user, username: "ungranted", grants: [] },
    ] });
    const create = vi.spyOn(context.api, "createInvite").mockResolvedValue(makeBenches().invites[0]);
    render(<ChannelAccess context={context} channel="design" grants={[]} close={vi.fn()} />);
    expect(screen.getByRole("heading", { name: "Invite to #design" })).toBeTruthy();
    const username = screen.getByLabelText("Registered username") as HTMLInputElement;
    if (role === "admin") {
      await waitFor(() => expect(Array.from(username.list?.options ?? [], option => option.value)).toEqual(["bob"]));
    } else {
      expect(search).not.toHaveBeenCalled();
      expect(username.list).toBeNull();
    }
    fireEvent.change(username, { target: { value: "@bob" } });
    fireEvent.change(screen.getByLabelText("Permissions"), { target: { value: "post" } });
    fireEvent.change(screen.getByLabelText("Access duration"), { target: { value: "never" } });
    fireEvent.click(screen.getByRole("button", { name: "Grant channel access" }));
    await waitFor(() => expect(context.refreshBench).toHaveBeenCalledTimes(1));
    expect(create).toHaveBeenCalledWith({
      channel_id: "design", recipient: "bob", channel_access: "post", channel_expiry: "never",
    });
  });

  it("keeps the expiry when changing just the permission", async () => {
    const context = makeContext();
    const grant = { invite_id: "one", sandbox_id: "sbx-alice", owner_username: "alice",
      recipient: "bob", channel_id: "design", channel_access: "agents" as const, expires_at: "2099-01-01T12:00:00Z" };
    const create = vi.spyOn(context.api, "createInvite").mockResolvedValue(makeBenches().invites[0]);
    render(<ChannelAccess context={context} channel="design" grants={[grant]} initial={grant} close={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("Permissions"), { target: { value: "read" } });
    fireEvent.click(screen.getByRole("button", { name: "Save access" }));
    await waitFor(() => expect(context.refreshBench).toHaveBeenCalledTimes(1));
    expect(create).toHaveBeenCalledWith({
      channel_id: "design", recipient: "bob", channel_access: "read", channel_expiry: grant.expires_at,
    });
  });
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

  it("strictly validates two-segment /_anvil/join/<sandbox_id>/<token> paths (F1)", () => {
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/tok-abc_123.XYZ")).toBe(true);
    expect(isSafeJoinPath("/_anvil/join/sbx_01.a/tok~9")).toBe(true);

    // Reject single-segment, three-segment, dot segments, schemes, query/fragment, whitespace
    expect(isSafeJoinPath("/_anvil/join/tok-only")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/tok-1/extra")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/../tok-1")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/..")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/./tok-1")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/.")).toBe(false);
    expect(
      isSafeJoinPath("//evil.example.test/_anvil/join/sbx-alice/tok-1")
    ).toBe(false);
    expect(isSafeJoinPath("javascript:alert(1)")).toBe(false);
    expect(
      isSafeJoinPath("https://bench.example.test/_anvil/join/sbx-alice/tok-1")
    ).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/tok-1?next=/evil")).toBe(
      false
    );
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/tok-1#frag")).toBe(false);
    expect(isSafeJoinPath("/_anvil/join/sbx-alice/a\\b")).toBe(false);
    expect(isSafeJoinPath(" /_anvil/join/sbx-alice/tok-1")).toBe(false);
  });

  it("creates an invite via <dialog>, displays & copies /_anvil/join/ path, and revokes via <dialog>", async () => {
    const createdInvite: InviteRecord = {
      invite_id: "inv-new-42",
      sandbox_id: "sbx-alice",
      join_path: "/_anvil/join/sbx-alice/tok-fresh-42",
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

    const origin = window.location.origin;
    const expectedFreshUrl = `${origin}/#benches/_anvil/join/sbx-alice/tok-fresh-42`;
    const expectedExistingUrl = `${origin}/#benches/_anvil/join/sbx-alice/tok-existing-1`;

    // Newly created copyable single-origin invite URL shown inside dialog
    expect(within(createDialog).getByText(expectedFreshUrl)).toBeTruthy();

    fireEvent.click(
      within(createDialog).getByRole("button", { name: /copy invite url/i })
    );
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(expectedFreshUrl);
    });

    fireEvent.click(within(createDialog).getByRole("button", { name: /done/i }));
    expect(createDialog.hasAttribute("open")).toBe(false);

    // Table shows both new and existing invites and copies full URL
    expect(screen.getByText(expectedFreshUrl)).toBeTruthy();
    expect(screen.getByText(expectedExistingUrl)).toBeTruthy();

    fireEvent.click(
      screen.getByRole("button", {
        name: /copy invite url for existing pairing/i,
      })
    );
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(expectedExistingUrl);
    });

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
      within(revokeDialog).getByText("/_anvil/join/sbx-alice/tok-fresh-42")
    ).toBeTruthy();

    fireEvent.click(
      within(revokeDialog).getByRole("button", { name: /^revoke invite$/i })
    );

    await waitFor(() => {
      expect(revokeSpy).toHaveBeenCalledWith("inv-new-42");
    });

    await waitFor(() => {
      expect(screen.queryByText(expectedFreshUrl)).toBeNull();
    });
    expect(screen.getByText(expectedExistingUrl)).toBeTruthy();
  });

  it("keeps live server-side invite visible and revocable when join_path fails validation (F7)", async () => {
    const badInvite: InviteRecord = {
      invite_id: "inv-bad-path",
      sandbox_id: "sbx-alice",
      join_path: "javascript:alert(1)",
      label: "Malformed link",
      created_at: "2026-12-26T12:00:00Z",
      expires_at: "2026-12-27T12:00:00Z",
      max_uses: 1,
      uses: 0,
    };

    const context = makeContext({
      benches: makeBenches({ invites: [] }),
    });
    vi.spyOn(context.api, "createInvite").mockResolvedValue(badInvite);
    const revokeSpy = vi
      .spyOn(context.api, "revokeInvite")
      .mockResolvedValue(undefined);

    render(<Benches context={context} />);

    fireEvent.click(
      screen.getAllByRole("button", { name: /^create invite link$/i })[0]
    );
    const createDialog = screen.getByRole("dialog", {
      name: /create invite link/i,
    });
    fireEvent.click(
      within(createDialog).getByRole("button", { name: /create link/i })
    );

    await waitFor(() => {
      expect(
        within(createDialog).getByText(/server returned an unsafe invite path/i)
      ).toBeTruthy();
    });

    // Close dialog and verify the invite is present in the table with Copy disabled and Revoke enabled
    fireEvent.click(within(createDialog).getByRole("button", { name: /^close$/i }));

    expect(screen.getByText("Malformed link")).toBeTruthy();
    expect(screen.getByText("Invalid invite path")).toBeTruthy();
    const copyBtn = screen.getByRole("button", {
      name: /copy invite url for malformed link/i,
    }) as HTMLButtonElement;
    expect(copyBtn.disabled).toBe(true);

    const revokeBtn = screen.getByRole("button", {
      name: /revoke invite link for malformed link/i,
    }) as HTMLButtonElement;
    expect(revokeBtn.disabled).toBe(false);

    fireEvent.click(revokeBtn);
    const revokeDialog = screen.getByRole("dialog", {
      name: /revoke invite link/i,
    });
    fireEvent.click(
      within(revokeDialog).getByRole("button", { name: /^revoke invite$/i })
    );

    await waitFor(() => {
      expect(revokeSpy).toHaveBeenCalledWith("inv-bad-path");
    });
    await waitFor(() => {
      expect(screen.queryByText("Malformed link")).toBeNull();
    });
  });

  it("shows safe manual-copy fallback and isolates created feedback from invite ID 'created' (F5)", async () => {
    const context = makeContext({
      benches: makeBenches({
        invites: [
          {
            invite_id: "created",
            sandbox_id: "sbx-alice",
            join_path: "/_anvil/join/sbx-alice/tok-created-id",
            label: "Collision test",
            created_at: "2026-12-26T10:00:00Z",
            expires_at: "2026-12-27T10:00:00Z",
            max_uses: 1,
            uses: 0,
          },
        ],
      }),
    });
    Object.defineProperty(navigator, "clipboard", {
      value: undefined,
      configurable: true,
    });

    render(<Benches context={context} />);

    fireEvent.click(
      screen.getByRole("button", {
        name: /copy invite url for collision test/i,
      })
    );

    await waitFor(() => {
      expect(
        screen.getByText(/clipboard access is unavailable/i)
      ).toBeTruthy();
    });
  });

  it("renders authoritative empty owned state instead of synthesizing from context.bench (F2)", () => {
    const context = makeContext({
      bench: makeBench({ sandbox_id: "sbx-bob", username: "bob" }),
      benches: makeBenches({
        owned: [],
        invited: [],
        invites: [],
      }),
    });

    render(<Benches context={context} />);

    expect(screen.getByText(/no owned bench provisioned yet/i)).toBeTruthy();
    expect(screen.queryByText(/@bob's Bench/i)).toBeNull();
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

  it("does not overlay active context.bench storage/toolchains/runtime onto unrelated owned benches (F3)", () => {
    const context = makeContext({
      bench: makeBench({ sandbox_id: "sbx-alice" }),
      benches: makeBenches({
        owned: [
          {
            sandbox_id: "sbx-alice",
            owner_principal: "human:" + "a".repeat(64),
            owner_username: "alice",
            track: "guest",
            status: "ready",
            relationship: "owner",
            switch_path: "/_anvil/mine",
          },
          {
            sandbox_id: "sbx-alice-secondary",
            owner_principal: "human:" + "a".repeat(64),
            owner_username: "alice",
            track: "staging",
            status: "stopped",
            relationship: "owner",
            switch_path: "/_anvil/switch/sbx-alice-secondary",
          },
        ],
      }),
    });

    render(<Benches context={context} />);

    const secondaryArticle = screen
      .getByText("sbx-alice-secondary")
      .closest("article") as HTMLElement;
    expect(secondaryArticle).not.toBeNull();
    expect(within(secondaryArticle).queryByText(/Hermes Runtime/i)).toBeNull();
    expect(within(secondaryArticle).queryByText("go 1.24")).toBeNull();
    expect(
      within(secondaryArticle).getByText(
        /storage telemetry unavailable for this bench/i
      )
    ).toBeTruthy();
  });

  it("isolates concurrent per-card pending states and surfaces 403 unauthorized switch errors without navigating away (F4)", async () => {
    let rejectBob!: (err: unknown) => void;
    let resolveCarol!: (ok: boolean) => void;

    const selectBench = vi.fn((sandboxId: string) => {
      if (sandboxId === "sbx-bob") {
        return new Promise<boolean>((_resolve, reject) => {
          rejectBob = reject;
        });
      }
      return new Promise<boolean>((resolve) => {
        resolveCarol = resolve;
      });
    });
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
    }) as HTMLButtonElement;
    const carolSwitchBtn = screen.getByRole("button", {
      name: /switch to @carol's bench/i,
    }) as HTMLButtonElement;

    // Trigger both switches concurrently
    fireEvent.click(bobSwitchBtn);
    expect(bobSwitchBtn.getAttribute("aria-busy")).toBe("true");
    expect(bobSwitchBtn.disabled).toBe(true);
    expect(carolSwitchBtn.disabled).toBe(false);

    fireEvent.click(carolSwitchBtn);
    expect(bobSwitchBtn.disabled).toBe(true);
    expect(carolSwitchBtn.disabled).toBe(true);

    // Reject @bob with 403 while @carol is still pending
    rejectBob(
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

    // @bob cleared pending & did NOT navigate; @carol MUST remain pending
    expect(bobSwitchBtn.disabled).toBe(false);
    expect(carolSwitchBtn.disabled).toBe(true);
    expect(carolSwitchBtn.getAttribute("aria-busy")).toBe("true");
    expect(navigate).not.toHaveBeenCalled();

    // Now finish @carol cleanly
    resolveCarol(true);
    await waitFor(() => {
      expect(carolSwitchBtn.disabled).toBe(false);
      expect(navigate).not.toHaveBeenCalled();
    });
  });

  it("ignores stale reloadBenches responses and preserves state across superseded mutations (F6)", async () => {
    let resolveStaleReload!: (res: BenchesResponse) => void;
    let firstAborted = false;

    const context = makeContext({
      benches: makeBenches({ invites: [] }),
    });
    vi.spyOn(context.api, "listMyBenches").mockImplementation(
      (signal?: AbortSignal) =>
        new Promise<BenchesResponse>((resolve) => {
          resolveStaleReload = resolve;
          signal?.addEventListener("abort", () => {
            firstAborted = true;
          });
        })
    );
    vi.spyOn(context.api, "createInvite").mockResolvedValue({
      invite_id: "inv-new-seq",
      sandbox_id: "sbx-alice",
      join_path: "/_anvil/join/sbx-alice/tok-seq-1",
      label: "Newer mutation",
      created_at: "2026-12-26T12:00:00Z",
      expires_at: "2026-12-27T12:00:00Z",
      max_uses: 1,
      uses: 0,
    });

    render(<Benches context={context} />);

    // Start an in-flight reload
    fireEvent.click(screen.getByRole("button", { name: /^refresh$/i }));

    // Perform a createInvite mutation while the reload is still in flight
    fireEvent.click(
      screen.getAllByRole("button", { name: /^create invite link$/i })[0]
    );
    const createDialog = screen.getByRole("dialog", {
      name: /create invite link/i,
    });
    fireEvent.click(
      within(createDialog).getByRole("button", { name: /create link/i })
    );

    await waitFor(() => {
      expect(
        within(createDialog).getByText(
          `${window.location.origin}/#benches/_anvil/join/sbx-alice/tok-seq-1`
        )
      ).toBeTruthy();
    });
    expect(firstAborted).toBe(true);

    // Even if the stale reload later resolves with empty invites, it must NOT overwrite newer state
    resolveStaleReload(makeBenches({ invites: [] }));
    fireEvent.click(within(createDialog).getByRole("button", { name: /done/i }));

    await waitFor(() => {
      expect(screen.getByText("Newer mutation")).toBeTruthy();
    });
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

  it("gates invite creation and renders a clean notice when guest_invites capability is false (T904)", () => {
    const restrictedBench = makeBench();
    restrictedBench.runtime.ui.capabilities.guest_invites = false;
    const context = makeContext({ bench: restrictedBench, setChannelAction: vi.fn() });

    render(<Benches context={context} />);

    expect(
      (
        screen.getByRole("button", {
          name: /^create invite link$/i,
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);
    expect(
      (
        screen.getByRole("button", {
          name: /^share bench$/i,
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);
    expect(screen.getByTestId("guest-invites-disabled-notice")).toBeTruthy();
    expect(screen.getByText(/whole-bench links are off/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Invite to a channel" }));
    expect(context.setChannelAction).toHaveBeenCalledWith({});
    expect(context.navigate).toHaveBeenCalledWith("swarm");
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
