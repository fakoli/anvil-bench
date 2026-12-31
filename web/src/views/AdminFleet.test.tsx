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
  type AdminHealthResponse,
  type FleetResponse,
  type SandboxActionResponse,
  type SessionResponse,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import { AdminFleet } from "./AdminFleet";
import { AdminHealth } from "./AdminHealth";

const GIB = 1024 * 1024 * 1024;

function makeAdminSession(
  overrides: Partial<SessionResponse> = {}
): SessionResponse {
  return {
    principal: "human:" + "a".repeat(64),
    username: "operator",
    role: "admin",
    csrf_token: "csrf1.admin.sig",
    expires_at: "2026-12-27T00:00:00Z",
    ...overrides,
  };
}

function makeFleetResponse(
  overrides: Partial<FleetResponse> = {}
): FleetResponse {
  return {
    capacity: {
      active_guests: 16,
      max_sandboxes: 20,
      data_free_bytes: 28 * GIB,
      data_min_free_bytes: 20 * GIB,
    },
    edge: {
      tunnel_healthy: true,
      active_connectors: 4,
      caddy_leaf_expires_in_seconds: 30 * 86400,
      connect_gateway_cert_expires_in_seconds: 18 * 3600,
      authelia_healthy: true,
      proxy_healthy: true,
      provisioner_healthy: true,
      egress_proxy_healthy: true,
    },
    sandboxes: [
      {
        sandbox_id: "sbx-alice",
        username: "alice",
        role: "member",
        phase: "ready",
        port: 19001,
        disk_used_bytes: Math.round(6.4 * GIB),
        disk_limit_bytes: 16 * GIB,
        inodes_used: 42_000,
        inodes_limit: 524_288,
        memory_attached: true,
        image_current: false,
        active_ws_connections: 2,
      },
      {
        sandbox_id: "sbx-bob",
        username: "bob",
        role: "member",
        phase: "stopped",
        port: 19002,
        disk_used_bytes: Math.round(14.8 * GIB),
        disk_limit_bytes: 16 * GIB,
        inodes_used: 410_000,
        inodes_limit: 524_288,
        memory_attached: false,
        image_current: true,
        active_ws_connections: 0,
      },
    ],
    ...overrides,
  };
}

function makeHealthResponse(
  overrides: Partial<AdminHealthResponse> = {}
): AdminHealthResponse {
  return {
    status: "degraded",
    checked_at: "2026-12-26T12:40:00Z",
    probes: [
      {
        name: "cloudflare_tunnel",
        status: "healthy",
        checked_at: "2026-12-26T12:40:00Z",
        latency_ms: 18,
      },
      {
        name: "caddy_leaf_cert",
        status: "healthy",
        checked_at: "2026-12-26T12:40:00Z",
        latency_ms: 9,
      },
      {
        name: "connect_gateway_cert",
        status: "expiring",
        checked_at: "2026-12-26T12:40:00Z",
        error_code: "cert_expiring",
        latency_ms: 5,
      },
      {
        name: "authelia",
        status: "healthy",
        checked_at: "2026-12-26T12:40:00Z",
        latency_ms: 12,
      },
      {
        name: "bench-proxy",
        status: "healthy",
        checked_at: "2026-12-26T12:40:00Z",
        latency_ms: 4,
      },
      {
        name: "bench-egress",
        status: "healthy",
        checked_at: "2026-12-26T12:40:00Z",
        latency_ms: 6,
      },
      {
        name: "bench-api",
        status: "healthy",
        checked_at: "2026-12-26T12:40:00Z",
        latency_ms: 2,
      },
      {
        name: "bench-provisioner",
        status: "unhealthy",
        checked_at: "2026-12-26T12:40:00Z",
        message: "dial_failed",
        error:
          "panic: dial unix /run/bench-provisioner.sock failed for tenant @alice stack: goroutine 42 [running]",
      } as AdminHealthResponse["probes"][number],
    ],
    backup: {
      healthy: true,
      method: "fsfreeze + restic",
      last_snapshot_id: "snap-20261226-01",
      last_snapshot_at: "2026-12-26T04:00:00Z",
      last_verified_at: "2026-12-26T04:12:00Z",
      status: "healthy",
      preserves_data_dir: true,
    },
    ...overrides,
  };
}

function makeContext(
  api: AnvilApiClient,
  session: SessionResponse | null = makeAdminSession()
): WorkspaceSlotContext {
  return {
    api,
    session,
    bench: null,
    benches: null,
    activeBenchId: null,
    theme: "light",
    navigate: vi.fn(),
    selectBench: vi.fn().mockResolvedValue(true),
    refreshBench: vi.fn().mockResolvedValue(undefined),
    notify: vi.fn(),
  };
}

function deferred<T>() {
  let resolveFn!: (value: T) => void;
  let rejectFn!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolveFn = res;
    rejectFn = rej;
  });
  return { promise, resolve: resolveFn, reject: rejectFn };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("AdminFleet", () => {
  it("does not mistake missing edge telemetry for an expired certificate", async () => {
    const api = new AnvilApiClient();
    const fleet = makeFleetResponse();
    fleet.edge.telemetry_unavailable = true;
    fleet.edge.caddy_leaf_expires_in_seconds = 0;
    vi.spyOn(api, "getAdminFleet").mockResolvedValue(fleet);
    render(<AdminFleet context={makeContext(api)} />);
    expect(await screen.findByText("Edge telemetry unavailable")).toBeTruthy();
    expect(screen.queryByText("Expired")).toBeNull();
  });

  it("renders max_sandboxes & guest storage gauges, staleness stamp, and <dialog>-confirmed upgrade sending { action: 'upgrade', confirm: true }", async () => {
    const api = new AnvilApiClient();
    const fleet = makeFleetResponse();
    vi.spyOn(api, "getAdminFleet").mockResolvedValue(fleet);
    const actionSpy = vi
      .spyOn(api, "runSandboxAction")
      .mockResolvedValue({
        sandbox_id: "sbx-alice",
        action: "upgrade",
        status: "ready",
        message: "Upgraded sbx-alice while preserving /sandbox/data.",
      } satisfies SandboxActionResponse);

    const context = makeContext(api);
    render(<AdminFleet context={context} />);

    // Gauges with role="progressbar", bounded percentage aria-valuenow, exact numeric readouts, and warning classes
    const sandboxGauge = await screen.findByRole("progressbar", {
      name: /Active guest sandboxes capacity/i,
    });
    expect(sandboxGauge.getAttribute("aria-valuenow")).toBe("80");
    expect(sandboxGauge.getAttribute("aria-valuemax")).toBe("100");
    expect(sandboxGauge.getAttribute("aria-valuetext")).toBe(
      "16 of 20 sandboxes (80%)"
    );
    expect(sandboxGauge.className).toContain("warn");
    expect(screen.getByText("16 / 20")).toBeTruthy();
    expect(screen.getByText("80% used")).toBeTruthy();

    const dataGauge = screen.getByRole("progressbar", {
      name: /Guest storage headroom/i,
    });
    expect(dataGauge.className).toContain("warn");
    expect(screen.getByText("28.0 GiB free")).toBeTruthy();

    // Explicit staleness stamp and Refresh button
    const staleness = screen.getByTestId("fleet-staleness");
    expect(staleness.textContent).toMatch(
      /Telemetry fetched \d{2}:\d{2}:\d{2} UTC/
    );
    expect(screen.getByRole("button", { name: "Refresh" })).toBeTruthy();

    // Sandbox table shows owner, ID, storage/inodes, image currency
    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    expect(within(aliceRow).getByText("@alice")).toBeTruthy();
    expect(within(aliceRow).getByText("Update available")).toBeTruthy();

    // Open <dialog> confirmation for Upgrade
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Upgrade @alice's sandbox sbx-alice/i,
      })
    );

    const dialog = screen.getByRole("dialog", { hidden: true });
    expect(dialog.hasAttribute("open")).toBe(true);
    expect(
      within(dialog).getByText(/preserving \/sandbox\/data/i)
    ).toBeTruthy();

    // Confirm upgrade
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Confirm upgrade" })
    );

    await waitFor(() => {
      expect(actionSpy).toHaveBeenCalledTimes(1);
    });
    expect(actionSpy).toHaveBeenCalledWith("sbx-alice", {
      action: "upgrade",
      confirm: true,
    });
    // Strict schema check: exactly { action, confirm } with zero extra keys
    const sentPayload = actionSpy.mock.calls[0][1];
    expect(Object.keys(sentPayload).sort()).toEqual(["action", "confirm"]);

    // Inline feedback & image currency updated
    expect(
      await screen.findByText(
        /Upgraded sbx-alice while preserving \/sandbox\/data/i
      )
    ).toBeTruthy();
    expect(within(aliceRow).getByText("Current")).toBeTruthy();
  });

  it("canceling the confirmation dialog dispatches no sandbox action", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminFleet").mockResolvedValue(makeFleetResponse());
    const actionSpy = vi.spyOn(api, "runSandboxAction");

    render(<AdminFleet context={makeContext(api)} />);
    await screen.findByText("sbx-alice");

    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Revoke @alice's sandbox sbx-alice/i,
      })
    );
    const dialog = screen.getByRole("dialog", { hidden: true });
    expect(dialog.hasAttribute("open")).toBe(true);

    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(dialog.hasAttribute("open")).toBe(false);
    expect(actionSpy).not.toHaveBeenCalled();
  });

  it("scopes pending state per sandbox and prevents a stale Refresh GET from overwriting a newer mutation", async () => {
    const api = new AnvilApiClient();
    const initialFleet = makeFleetResponse();
    const staleRefresh = deferred<FleetResponse>();
    let refreshSignal: AbortSignal | undefined;

    const getFleetSpy = vi
      .spyOn(api, "getAdminFleet")
      .mockResolvedValueOnce(initialFleet)
      .mockImplementationOnce((signal) => {
        refreshSignal = signal;
        return staleRefresh.promise;
      });

    const upgradeDeferred = deferred<SandboxActionResponse>();
    vi.spyOn(api, "runSandboxAction").mockReturnValueOnce(
      upgradeDeferred.promise
    );

    const context = makeContext(api);
    render(<AdminFleet context={context} />);

    await screen.findByText("sbx-alice");

    // Start a slow manual Refresh GET
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(getFleetSpy).toHaveBeenCalledTimes(2);

    // Trigger Upgrade on sbx-alice while slow Refresh is in flight
    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    const bobRow = screen.getByText("sbx-bob").closest("tr")!;

    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Upgrade @alice's sandbox sbx-alice/i,
      })
    );
    const dialog = screen.getByRole("dialog", { hidden: true });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Confirm upgrade" })
    );

    // Slow Refresh GET must be aborted immediately on mutation
    expect(refreshSignal?.aborted).toBe(true);

    // Per-sandbox scoped pending state: ONLY sbx-alice buttons are disabled; sbx-bob remains interactive
    const aliceUpgradeBtn = within(aliceRow).getByRole("button", {
      name: /Upgrade @alice's sandbox sbx-alice/i,
    }) as HTMLButtonElement;
    expect(aliceUpgradeBtn.disabled).toBe(true);
    expect(aliceUpgradeBtn.getAttribute("aria-busy")).toBe("true");
    expect(
      (
        within(aliceRow).getByRole("button", {
          name: /Stop @alice's sandbox sbx-alice/i,
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);

    // Sibling sbx-bob remains enabled!
    expect(
      (
        within(bobRow).getByRole("button", {
          name: /Start @bob's sandbox sbx-bob/i,
        }) as HTMLButtonElement
      ).disabled
    ).toBe(false);

    // Resolve the mutation
    upgradeDeferred.resolve({
      sandbox_id: "sbx-alice",
      action: "upgrade",
      status: "ready",
      message: "Upgraded sbx-alice.",
    });

    await waitFor(() => {
      expect(within(aliceRow).getByText("Current")).toBeTruthy();
    });

    // Now resolve the stale Refresh GET with outdated data (image_current: false, phase: "stopped")
    staleRefresh.resolve(
      makeFleetResponse({
        sandboxes: [
          {
            ...initialFleet.sandboxes[0],
            phase: "stopped",
            image_current: false,
          },
        ],
      })
    );

    // Confirm stale Refresh did NOT overwrite post-mutation state
    await waitFor(() => {
      expect(within(aliceRow).getByText("Current")).toBeTruthy();
      expect(within(aliceRow).getByText("ready")).toBeTruthy();
    });
  });

  it("aborts a Refresh started during an in-flight mutation and never leaves Refresh stuck disabled (F001)", async () => {
    const api = new AnvilApiClient();
    const midMutationRefresh = deferred<FleetResponse>();
    let midRefreshSignal: AbortSignal | undefined;

    vi.spyOn(api, "getAdminFleet")
      .mockResolvedValueOnce(makeFleetResponse())
      .mockImplementationOnce((signal) => {
        midRefreshSignal = signal;
        return midMutationRefresh.promise;
      });

    const upgradeDeferred = deferred<SandboxActionResponse>();
    vi.spyOn(api, "runSandboxAction").mockReturnValueOnce(
      upgradeDeferred.promise
    );

    render(<AdminFleet context={makeContext(api)} />);
    await screen.findByText("sbx-alice");

    // Start mutation first
    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Upgrade @alice's sandbox sbx-alice/i,
      })
    );
    const dialog = screen.getByRole("dialog", { hidden: true });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Confirm upgrade" })
    );

    // Click Refresh WHILE the mutation is still in flight
    const refreshBtn = screen.getByRole("button", {
      name: "Refresh",
    }) as HTMLButtonElement;
    fireEvent.click(refreshBtn);
    expect(
      (
        screen.getByRole("button", {
          name: "Refreshing…",
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);

    // Mutation resolves BEFORE the mid-mutation Refresh GET settles
    upgradeDeferred.resolve({
      sandbox_id: "sbx-alice",
      action: "upgrade",
      status: "ready",
      message: "Upgraded sbx-alice.",
    });

    await waitFor(() => {
      const recovered = screen.getByRole("button", {
        name: "Refresh",
      }) as HTMLButtonElement;
      expect(recovered.disabled).toBe(false);
    });
    expect(midRefreshSignal?.aborted).toBe(true);

    // Even if the superseded GET later resolves, Refresh stays enabled
    midMutationRefresh.resolve(makeFleetResponse());
    await waitFor(() => {
      expect(
        (screen.getByRole("button", { name: "Refresh" }) as HTMLButtonElement)
          .disabled
      ).toBe(false);
    });
  });

  it("keeps queued 'accepted' action acknowledgement separate from completed state and preserves fetchedAt (F002)", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminFleet").mockResolvedValueOnce(makeFleetResponse());
    vi.spyOn(api, "runSandboxAction").mockResolvedValueOnce({
      sandbox_id: "sbx-alice",
      action: "upgrade",
      status: "accepted",
      message: "sandbox action queued",
    });

    render(<AdminFleet context={makeContext(api)} />);
    await screen.findByText("sbx-alice");

    const initialStaleness = screen.getByTestId("fleet-staleness").textContent;
    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    expect(within(aliceRow).getByText("Update available")).toBeTruthy();
    expect(within(aliceRow).getByText(/2 ws/)).toBeTruthy();

    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Upgrade @alice's sandbox sbx-alice/i,
      })
    );
    const dialog = screen.getByRole("dialog", { hidden: true });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Confirm upgrade" })
    );

    expect(await screen.findByText("sandbox action queued")).toBeTruthy();
    // Queued acknowledgement must NOT falsely mark image Current or wipe connections or reset fetchedAt
    expect(within(aliceRow).getByText("Update available")).toBeTruthy();
    expect(within(aliceRow).getByText(/2 ws/)).toBeTruthy();
    expect(screen.getByTestId("fleet-staleness").textContent).toBe(
      initialStaleness
    );
  });

  it("handles malformed fleet sandbox rows as a controlled error instead of crashing render (F004)", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminFleet").mockResolvedValueOnce({
      ...makeFleetResponse(),
      sandboxes: [null as unknown as FleetResponse["sandboxes"][number]],
    });

    render(<AdminFleet context={makeContext(api)} />);
    expect(
      await screen.findByText(/Fleet telemetry payload was malformed/i)
    ).toBeTruthy();
  });

  it("gates empty state on !loadError && !loading", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminFleet")
      .mockRejectedValueOnce(
        new ApiError(503, "backend_unavailable", "Control plane unavailable.")
      )
      .mockResolvedValueOnce(makeFleetResponse({ sandboxes: [] }));

    const context = makeContext(api);
    render(<AdminFleet context={context} />);

    expect(
      await screen.findByText("Control plane unavailable.")
    ).toBeTruthy();
    expect(
      screen.queryByText(/No guest sandboxes provisioned/i)
    ).toBeNull();

    // Retry succeeds with 0 sandboxes -> empty state now renders
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(
      await screen.findByText(/No guest sandboxes provisioned/i)
    ).toBeTruthy();
  });

  it("enforces zero-leak 403 gate on non-admin session and aborts late GET race on 403 mutation", async () => {
    // 1. Non-admin session immediately shows access-denied with zero API calls
    const memberApi = new AnvilApiClient();
    const memberFleetSpy = vi.spyOn(memberApi, "getAdminFleet");
    const memberCtx = makeContext(
      memberApi,
      makeAdminSession({ role: "member", username: "alice" })
    );
    const { unmount } = render(<AdminFleet context={memberCtx} />);

    expect(screen.getByText("Access denied")).toBeTruthy();
    expect(memberFleetSpy).not.toHaveBeenCalled();
    expect(screen.queryByText("sbx-alice")).toBeNull();
    unmount();

    // 2. Late GET race abort when 403 arrives during an in-flight Refresh
    const api = new AnvilApiClient();
    const initialFleet = makeFleetResponse();
    const lateRefresh = deferred<FleetResponse>();
    let refreshSignal: AbortSignal | undefined;

    vi.spyOn(api, "getAdminFleet")
      .mockResolvedValueOnce(initialFleet)
      .mockImplementationOnce((signal) => {
        refreshSignal = signal;
        return lateRefresh.promise;
      });

    vi.spyOn(api, "runSandboxAction").mockRejectedValueOnce(
      new ApiError(
        403,
        "admin_required",
        "Administrator privileges are required to view or modify the Operator Console."
      )
    );

    const context = makeContext(api);
    render(<AdminFleet context={context} />);

    await screen.findByText("sbx-alice");

    // Kick off a slow Refresh GET
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    // Trigger action that returns 403
    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Stop @alice's sandbox sbx-alice/i,
      })
    );
    const dialog = screen.getByRole("dialog", { hidden: true });
    fireEvent.click(
      within(dialog).getByRole("button", { name: "Confirm stop" })
    );

    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(refreshSignal?.aborted).toBe(true);
    expect(screen.queryByText("sbx-alice")).toBeNull();
    expect(screen.queryByText("@alice")).toBeNull();

    // Even if the late GET resolves afterwards with tenant telemetry, latch holds and zero telemetry leaks
    lateRefresh.resolve(makeFleetResponse());
    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(screen.queryByText("sbx-alice")).toBeNull();
    expect(screen.queryByText("@bob")).toBeNull();
  });

  it("T904: renders fleet.edge telemetry and keeps fleet interactive on non-auth 403s while latching on revoked", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminFleet").mockResolvedValue(makeFleetResponse());
    const actionSpy = vi
      .spyOn(api, "runSandboxAction")
      .mockRejectedValueOnce(
        new ApiError(
          403,
          "csrf_invalid",
          "Your security token expired or did not match this session. Refresh the page and try again."
        )
      )
      .mockRejectedValueOnce(
        new ApiError(
          403,
          "protected_principal",
          "This protected operator account cannot be modified, disabled, or deleted from the console."
        )
      )
      .mockRejectedValueOnce(
        new ApiError(
          403,
          "revoked",
          "Your session has been revoked by an operator. Sign in again to start a new session."
        )
      );

    render(<AdminFleet context={makeContext(api)} />);

    // fleet.edge telemetry card renders cleanly
    const edgeCard = await screen.findByTestId("fleet-edge-card");
    expect(within(edgeCard).getByText("4 connectors")).toBeTruthy();
    expect(within(edgeCard).getByText(/Expires in 30d 0h/i)).toBeTruthy();
    expect(within(edgeCard).getByText("18h 0m").classList.contains("stamp-amber")).toBe(false);
    expect(within(edgeCard).getByText("Authelia")).toBeTruthy();
    expect(within(edgeCard).getByText("bench-proxy")).toBeTruthy();
    expect(within(edgeCard).getByText("bench-provisioner")).toBeTruthy();
    expect(within(edgeCard).getByText("bench-egress")).toBeTruthy();

    // 1. 403 csrf_invalid shows inline error and keeps fleet table interactive (NO Access denied latch)
    const aliceRow = screen.getByText("sbx-alice").closest("tr")!;
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Stop @alice's sandbox sbx-alice/i,
      })
    );
    fireEvent.click(
      within(screen.getByRole("dialog", { hidden: true })).getByRole("button", {
        name: "Confirm stop",
      })
    );
    expect(
      await screen.findByText(/security token expired/i)
    ).toBeTruthy();
    expect(screen.queryByText("Access denied")).toBeNull();
    expect(screen.getByText("sbx-alice")).toBeTruthy();

    // 2. 403 protected_principal shows inline error and keeps fleet table interactive
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Revoke @alice's sandbox sbx-alice/i,
      })
    );
    fireEvent.click(
      within(screen.getByRole("dialog", { hidden: true })).getByRole("button", {
        name: "Confirm revoke",
      })
    );
    expect(
      await screen.findByText(/protected operator account/i)
    ).toBeTruthy();
    expect(screen.queryByText("Access denied")).toBeNull();
    expect(screen.getByText("sbx-alice")).toBeTruthy();

    // 3. 403 revoked DOES latch Access denied
    fireEvent.click(
      within(aliceRow).getByRole("button", {
        name: /Stop @alice's sandbox sbx-alice/i,
      })
    );
    fireEvent.click(
      within(screen.getByRole("dialog", { hidden: true })).getByRole("button", {
        name: "Confirm stop",
      })
    );
    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(screen.queryByText("sbx-alice")).toBeNull();
    expect(actionSpy).toHaveBeenCalledTimes(3);
  });

  it("T904 F1 & F2: shows Daemons Degraded when tunnel is healthy but a daemon is down, and rejects malformed fleet.edge", async () => {
    // F1: tunnel_healthy: true + proxy_healthy: false -> "Daemons Degraded" (never "Ingress Healthy")
    const api = new AnvilApiClient();
    const baseFleet = makeFleetResponse();
    vi.spyOn(api, "getAdminFleet").mockResolvedValueOnce({
      ...baseFleet,
      edge: {
        ...baseFleet.edge,
        tunnel_healthy: true,
        proxy_healthy: false,
      },
    });

    render(<AdminFleet context={makeContext(api)} />);
    const edgeCard = await screen.findByTestId("fleet-edge-card");
    expect(within(edgeCard).getByText("Daemons Degraded")).toBeTruthy();
    expect(within(edgeCard).queryByText("Ingress Healthy")).toBeNull();
    expect(within(edgeCard).queryByText("All Healthy")).toBeNull();

    cleanup();

    // F2: malformed edge payload rejected safely as controlled error
    const badApi = new AnvilApiClient();
    vi.spyOn(badApi, "getAdminFleet").mockResolvedValueOnce({
      ...baseFleet,
      edge: {
        ...baseFleet.edge,
        active_connectors: "four" as unknown as number,
      },
    });

    render(<AdminFleet context={makeContext(badApi)} />);
    expect(
      await screen.findByText(/Fleet telemetry payload was malformed/i)
    ).toBeTruthy();
  });
});

describe("AdminHealth", () => {
  it("renders healthy, degraded, and unavailable probes + backup drill without leaking raw probe errors or stack traces", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminHealth").mockResolvedValue(makeHealthResponse());

    const context = makeContext(api);
    render(<AdminHealth context={context} />);

    // Overall status & staleness stamp
    expect(await screen.findByText("Overall: Degraded")).toBeTruthy();
    expect(screen.getByTestId("health-staleness").textContent).toMatch(
      /Probes checked 12:40:00 UTC/
    );

    // Edge & cert probes
    expect(screen.getByText("Cloudflare Tunnel")).toBeTruthy();
    expect(screen.getByText("Latency: 18 ms")).toBeTruthy();
    expect(screen.getByText("Caddy TLS Leaf")).toBeTruthy();
    expect(
      screen.getByText("Connect gateway certificate")
    ).toBeTruthy();
    expect(
      screen.getByText(/TLS certificate is approaching expiration/i)
    ).toBeTruthy();
    expect(screen.getByText("Authelia")).toBeTruthy();

    // All 4 daemon probes
    expect(screen.getByText("bench-proxy")).toBeTruthy();
    expect(screen.getByText("bench-egress")).toBeTruthy();
    expect(screen.getByText("bench-api")).toBeTruthy();
    expect(screen.getByText("bench-provisioner")).toBeTruthy();

    // Status stamps (Healthy / Degraded / Unavailable)
    expect(screen.getAllByText("Healthy").length).toBeGreaterThanOrEqual(6);
    expect(screen.getAllByText("Degraded").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Unavailable").length).toBeGreaterThanOrEqual(1);

    // Backup drill summary
    expect(screen.getByText("fsfreeze + restic")).toBeTruthy();
    expect(screen.getByText("snap-20261226-01")).toBeTruthy();
    expect(
      screen.getByText("Verified (/sandbox/data preserved)")
    ).toBeTruthy();

    // Strict zero-leak check: raw stack trace and tenant @alice inside probe.error must NOT appear in DOM
    expect(screen.queryByText(/goroutine 42/i)).toBeNull();
    expect(screen.queryByText(/bench-provisioner\.sock/i)).toBeNull();
    expect(screen.queryByText(/@alice/i)).toBeNull();
  });

  it("displays Unavailable instead of fabricated method/integrity labels when backup lookup fails (F003)", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminHealth").mockResolvedValueOnce(
      makeHealthResponse({
        backup: {
          healthy: false,
          status: "unavailable",
        },
      })
    );

    render(<AdminHealth context={makeContext(api)} />);
    await screen.findByText("Latest Verified Backup Drill");

    expect(screen.queryByText("Crash-consistent snapshot")).toBeNull();
    expect(screen.queryByText("Status recorded")).toBeNull();
    expect(screen.getAllByText("Unavailable").length).toBeGreaterThanOrEqual(4);
  });

  it("handles malformed health probe entries as a controlled error instead of throwing during render (F004)", async () => {
    const api = new AnvilApiClient();
    vi.spyOn(api, "getAdminHealth").mockResolvedValueOnce({
      status: "healthy",
      checked_at: "2026-12-26T12:40:00Z",
      probes: [null as unknown as AdminHealthResponse["probes"][number]],
    });

    render(<AdminHealth context={makeContext(api)} />);
    expect(
      await screen.findByText(/Health probe telemetry payload was malformed/i)
    ).toBeTruthy();
  });

  it("rejects malformed backup fields (non-string method/snapshot_id, non-boolean preserves_data_dir) safely (F004)", async () => {
    const malformedBackups = [
      { healthy: true, status: "healthy", method: 123 },
      { healthy: true, status: "healthy", last_snapshot_id: {} },
      { healthy: true, status: "healthy", preserves_data_dir: "yes" },
    ];

    for (const badBackup of malformedBackups) {
      const api = new AnvilApiClient();
      vi.spyOn(api, "getAdminHealth").mockResolvedValueOnce(
        makeHealthResponse({
          backup: badBackup as unknown as AdminHealthResponse["backup"],
        })
      );

      render(<AdminHealth context={makeContext(api)} />);
      expect(
        await screen.findByText(/Health probe telemetry payload was malformed/i)
      ).toBeTruthy();
      cleanup();
    }
  });

  it("enforces strict 403 zero-leak gate and aborts late GET race on AdminHealth", async () => {
    const api = new AnvilApiClient();
    const initialHealth = makeHealthResponse();
    const lateGet = deferred<AdminHealthResponse>();
    let lateSignal: AbortSignal | undefined;

    vi.spyOn(api, "getAdminHealth")
      .mockResolvedValueOnce(initialHealth)
      .mockImplementationOnce((signal) => {
        lateSignal = signal;
        return lateGet.promise;
      });

    const context = makeContext(api);
    const { rerender } = render(<AdminHealth context={context} />);

    expect(await screen.findByText("snap-20261226-01")).toBeTruthy();

    // Trigger slow refresh #2
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    // Re-render with downgraded non-admin role -> immediately aborts slow GET and wipes telemetry
    const revokedCtx = makeContext(
      api,
      makeAdminSession({ role: "member", username: "operator" })
    );
    rerender(<AdminHealth context={revokedCtx} />);

    expect(screen.getByText("Access denied")).toBeTruthy();
    expect(lateSignal?.aborted).toBe(true);
    expect(screen.queryByText("snap-20261226-01")).toBeNull();
    expect(screen.queryByText("Cloudflare Tunnel")).toBeNull();

    // Late GET resolving after access denied cannot repopulate telemetry
    lateGet.resolve(makeHealthResponse());
    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(screen.queryByText("snap-20261226-01")).toBeNull();

    // Also verify direct 403 response from GET /api/v1/admin/health
    cleanup();
    const api403 = new AnvilApiClient();
    vi.spyOn(api403, "getAdminHealth").mockRejectedValueOnce(
      new ApiError(
        403,
        "admin_required",
        "Administrator privileges are required."
      )
    );
    render(<AdminHealth context={makeContext(api403)} />);

    expect(await screen.findByText("Access denied")).toBeTruthy();
    expect(screen.queryByText("snap-20261226-01")).toBeNull();
    expect(screen.queryByText("Cloudflare Tunnel")).toBeNull();
  });
});

describe("Public-safe hygiene", () => {
  it("contains zero external CDN URLs or localhost references in AdminFleet views and CSS", () => {
    const files = ["AdminFleet.tsx", "AdminHealth.tsx", "AdminFleet.css"];
    for (const file of files) {
      const content = readFileSync(resolve(__dirname, file), "utf8");
      expect(content).not.toMatch(/https?:\/\//i);
      expect(content).not.toMatch(/\blocalhost\b/i);
    }
  });
});
