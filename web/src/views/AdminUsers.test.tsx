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
import {
  AnvilApiClient,
  CSRF_HEADER_NAME,
  type AdminUser,
  type RouterApprovalRequest,
  type SessionResponse,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import { AdminApprovals } from "./AdminApprovals";
import { AdminUsers } from "./AdminUsers";

afterEach(() => {
  cleanup();
});

const OPERATOR_PRINCIPAL = `human:${"0".repeat(64)}`;
const ADMIN_PRINCIPAL = `human:${"a".repeat(64)}`;
const ALICE_PRINCIPAL = `human:${"b".repeat(64)}`;
const BOB_PRINCIPAL = `human:${"c".repeat(64)}`;

function makeSession(
  overrides: Partial<SessionResponse> = {}
): SessionResponse {
  return {
    principal: ADMIN_PRINCIPAL,
    username: "admin-user",
    role: "admin",
    csrf_token: "csrf1.testpayload.testsig",
    expires_at: "2026-12-27T00:00:00Z",
    ...overrides,
  };
}

function makeUsers(): AdminUser[] {
  return [
    {
      principal: OPERATOR_PRINCIPAL,
      username: "operator",
      email: "operator@example.test",
      role: "admin",
      track: "operator",
      grants: ["bench:admin", "bench:member"],
      disabled: false,
      protected: true,
      sandbox_id: "operator",
      created_at: "2026-12-20T10:00:00Z",
    },
    {
      principal: ADMIN_PRINCIPAL,
      username: "admin-user",
      email: "admin-user@example.test",
      role: "admin",
      track: "guest",
      grants: ["bench:admin", "bench:member"],
      disabled: false,
      sandbox_id: "admin-user",
      created_at: "2026-12-21T10:00:00Z",
    },
    {
      principal: ALICE_PRINCIPAL,
      username: "alice",
      email: "alice@example.test",
      role: "member",
      track: "guest",
      grants: ["bench:member"],
      disabled: false,
      sandbox_id: "alice",
      created_at: "2026-12-22T12:00:00Z",
    },
  ];
}

function makeApprovals(): RouterApprovalRequest[] {
  return [
    {
      approval_id: "apr-1",
      principal: ALICE_PRINCIPAL,
      username: "alice",
      requested_models: ["anvil/llm.primary", "anvil/llm.fast"],
      reason: "Need inference for swarm worktree",
      status: "pending",
      created_at: "2026-12-26T09:15:00Z",
    },
    {
      approval_id: "apr-2",
      principal: BOB_PRINCIPAL,
      username: "bob",
      requested_models: ["anvil/llm.primary"],
      status: "pending",
      created_at: "2026-12-26T09:30:00Z",
    },
  ];
}

function makeContext(
  fetchImpl: typeof fetch,
  session: SessionResponse | null = makeSession()
): {
  context: WorkspaceSlotContext;
  navigate: ReturnType<typeof vi.fn>;
  notify: ReturnType<typeof vi.fn>;
} {
  const api = new AnvilApiClient({ fetchImpl });
  if (session?.csrf_token) {
    api.setCsrfToken(session.csrf_token);
  }
  const navigate = vi.fn();
  const notify = vi.fn();
  const context: WorkspaceSlotContext = {
    api,
    session,
    bench: null,
    benches: null,
    activeBenchId: null,
    theme: "light",
    navigate,
    selectBench: vi.fn(async () => true),
    refreshBench: vi.fn(async () => {}),
    notify,
  };
  return { context, navigate, notify };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      [CSRF_HEADER_NAME]: "csrf1.testpayload.testsig",
    },
  });
}

describe("AdminUsers — Create user, search, row drawer, dirty Save, and typed-username Delete", () => {
  it("explains the Connect username rule before submission and blocks a leading digit", async () => {
    const fetchUsers = vi.fn(async () => jsonResponse({ users: makeUsers(), connect_enrollment: true }));
    const { context } = makeContext(fetchUsers);
    render(<AdminUsers context={context} />);
    fireEvent.click(await screen.findByRole("button", { name: "+ Invite member" }));
    const form = within(screen.getByRole("dialog", { name: "Invite member" }));
    const username = form.getByRole("textbox", { name: "Username", description: /Start with a lowercase letter/ });
    fireEvent.change(username, { target: { value: "3bob" } });
    fireEvent.change(form.getByLabelText("Email address"), { target: { value: "bob@example.test" } });
    fetchUsers.mockClear();
    fireEvent.click(form.getByRole("button", { name: "Send invitation" }));
    expect(form.getByRole("alert").textContent).toMatch(/Start with a lowercase letter/);
    expect(fetchUsers).not.toHaveBeenCalled();
  });

  it("validates + Create user inline and posts a schema-valid CreateUserRequest payload", async () => {
    const schemaRaw = readFileSync(
      resolve(process.cwd(), "../contracts/control-api.v1.json"),
      "utf8"
    );
    const schema = JSON.parse(schemaRaw) as {
      $defs: {
        CreateUserRequest: {
          required: string[];
          properties: { username: { pattern: string } };
        };
      };
    };
    const requiredKeys = [...schema.$defs.CreateUserRequest.required].sort();
    const usernameRegex = new RegExp(
      schema.$defs.CreateUserRequest.properties.username.pattern
    );

    const postedBodies: Array<Record<string, unknown>> = [];
    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/users") && method === "GET") {
        return jsonResponse({ users: makeUsers() });
      }
      if (url.endsWith("/admin/users") && method === "POST") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        postedBodies.push(body);
        return jsonResponse(
          {
            principal: BOB_PRINCIPAL,
            username: body.username,
            email: body.email,
            role: body.role,
            track: "guest",
            grants: body.grants,
            disabled: false,
            sandbox_id: body.username,
            password_setup_requested: body.send_password_setup_email,
            created_at: "2026-12-26T12:10:00Z",
          },
          201
        );
      }
      return jsonResponse({ error: "not_found" }, 404);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "+ Create user" }));

    const dialog = screen.getByRole("dialog", { name: "Create user" });
    const inDialog = within(dialog);

    // Invalid username, invalid email, and 0 grants should block POST with inline errors
    fireEvent.change(inDialog.getByLabelText("Username"), {
      target: { value: "Bad_User!" },
    });
    fireEvent.change(inDialog.getByLabelText("Email address"), {
      target: { value: "not-an-email" },
    });
    // Uncheck default bench:member grant so grants is empty
    fireEvent.click(inDialog.getByLabelText("bench:member"));

    fireEvent.click(inDialog.getByRole("button", { name: "Create user" }));

    expect(
      inDialog.getByText(/Use 2–32 lowercase letters, digits, or hyphens/i)
    ).toBeTruthy();
    expect(inDialog.getByText(/Enter a valid bare email address/i)).toBeTruthy();
    expect(
      inDialog.getByText(/Select at least 1 initial service grant/i)
    ).toBeTruthy();
    expect(postedBodies).toHaveLength(0);

    // Fix fields to valid schema values
    fireEvent.change(inDialog.getByLabelText("Username"), {
      target: { value: "bob-dev" },
    });
    fireEvent.change(inDialog.getByLabelText("Email address"), {
      target: { value: "bob@example.test" },
    });
    fireEvent.change(inDialog.getByLabelText("Role"), {
      target: { value: "member" },
    });
    fireEvent.click(inDialog.getByLabelText("bench:member"));
    fireEvent.click(inDialog.getByLabelText("router:inference"));

    fireEvent.click(inDialog.getByRole("button", { name: "Create user" }));

    await waitFor(() => {
      expect(postedBodies).toHaveLength(1);
    });

    const payload = postedBodies[0];
    expect(Object.keys(payload).sort()).toEqual(requiredKeys);
    expect(usernameRegex.test(String(payload.username))).toBe(true);
    expect(payload).toEqual({
      username: "bob-dev",
      email: "bob@example.test",
      role: "member",
      grants: ["bench:member", "router:inference"],
      send_password_setup_email: true,
    });

    await waitFor(() => {
      expect(screen.getByText("@bob-dev")).toBeTruthy();
      expect(
        screen.getByText(
          /Created @bob-dev and dispatched password setup email/i
        )
      ).toBeTruthy();
    });
  });

  it("filters users by username, email, role, and opaque principal", async () => {
    const mockFetch: typeof fetch = vi.fn(async () =>
      jsonResponse({ users: makeUsers() })
    );
    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    const search = screen.getByLabelText("Search users");

    // Filter by opaque principal
    fireEvent.change(search, { target: { value: "b".repeat(16) } });
    expect(screen.getByText("@alice")).toBeTruthy();
    expect(screen.queryByText("@operator")).toBeNull();
    expect(screen.getByText("1 of 3 users")).toBeTruthy();

    // Filter by role
    fireEvent.change(search, { target: { value: "admin" } });
    expect(screen.getByText("@operator")).toBeTruthy();
    expect(screen.getByText("@admin-user")).toBeTruthy();
    expect(screen.queryByText("@alice")).toBeNull();

    // Filter by email
    fireEvent.change(search, { target: { value: "alice@example.test" } });
    expect(screen.getByText("@alice")).toBeTruthy();
    expect(screen.getByText("1 of 3 users")).toBeTruthy();

    // Clear search
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.getByText("3 of 3 users")).toBeTruthy();
  });

  it("supports collapsed row drawers and dirty-checked Save (0 grants rejected when enabled, allowed when disabled)", async () => {
    const patchRequests: Array<{ url: string; body: Record<string, unknown> }> =
      [];
    const users = makeUsers();

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/users") && method === "GET") {
        return jsonResponse({ users });
      }
      if (url.includes("/admin/users/") && method === "PATCH") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        patchRequests.push({ url, body });
        const target = users.find((u) => u.principal === ALICE_PRINCIPAL)!;
        const updated: AdminUser = {
          ...target,
          role: (body.role as AdminUser["role"]) ?? target.role,
          grants: Array.isArray(body.grants)
            ? (body.grants as string[])
            : target.grants,
          disabled:
            typeof body.disabled === "boolean"
              ? body.disabled
              : target.disabled,
        };
        return jsonResponse(updated);
      }
      return jsonResponse({ error: "not_found" }, 404);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    // Drawers start collapsed
    expect(
      screen.queryByLabelText("Edit settings for @alice")
    ).toBeNull();

    // Expand @alice drawer
    fireEvent.click(screen.getByRole("button", { name: "Edit @alice" }));
    const drawer = screen.getByLabelText("Edit settings for @alice");
    const inDrawer = within(drawer);

    const saveBtn = inDrawer.getByRole("button", {
      name: "Save changes for @alice",
    }) as HTMLButtonElement;
    // Save is disabled until dirty
    expect(saveBtn.disabled).toBe(true);

    // Unchecking the sole grant while enabled shows validation error and blocks Save
    fireEvent.click(inDrawer.getByLabelText("Grant bench:member for @alice"));
    expect(
      inDrawer.getByText(/Active users require at least 1 service grant/i)
    ).toBeTruthy();
    expect(saveBtn.disabled).toBe(true);
    expect(patchRequests).toHaveLength(0);

    // Toggling Disable account permits saving with 0 grants
    fireEvent.click(inDrawer.getByLabelText("Disable @alice"));
    expect(
      inDrawer.queryByText(/Active users require at least 1 service grant/i)
    ).toBeNull();
    expect(saveBtn.disabled).toBe(false);

    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(patchRequests).toHaveLength(1);
    });

    expect(patchRequests[0].url).toBe(
      `/api/v1/admin/users/${encodeURIComponent(ALICE_PRINCIPAL)}`
    );
    expect(patchRequests[0].body).toEqual({
      grants: [],
      disabled: true,
    });

    await waitFor(() => {
      expect(inDrawer.getByText(/Saved updates for @alice/i)).toBeTruthy();
      expect(saveBtn.disabled).toBe(true);
    });

    // Re-enabling a disabled user who has 0 grants must require >= 1 grant before Save enables
    fireEvent.click(inDrawer.getByLabelText("Disable @alice"));
    expect(
      inDrawer.getByText(/Active users require at least 1 service grant/i)
    ).toBeTruthy();
    expect(saveBtn.disabled).toBe(true);

    // Adding a custom grant re-enables Save and sends both grants and disabled: false
    fireEvent.change(inDrawer.getByLabelText("Custom grant for @alice"), {
      target: { value: "swarm:board" },
    });
    fireEvent.click(inDrawer.getByRole("button", { name: "Add grant" }));
    expect(saveBtn.disabled).toBe(false);

    fireEvent.click(saveBtn);
    await waitFor(() => {
      expect(patchRequests).toHaveLength(2);
    });
    expect(patchRequests[1].body).toEqual({
      grants: ["swarm:board"],
      disabled: false,
    });
  });

  it("requires exact typed username in <dialog> Delete and protects self & operator accounts", async () => {
    const deleteRequests: Array<{
      url: string;
      body: Record<string, unknown>;
    }> = [];

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/users") && method === "GET") {
        return jsonResponse({ users: makeUsers() });
      }
      if (url.includes("/admin/users/") && method === "DELETE") {
        deleteRequests.push({
          url,
          body: JSON.parse(String(init?.body)) as Record<string, unknown>,
        });
        return jsonResponse({ deleted: true });
      }
      return jsonResponse({ error: "not_found" }, 404);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@operator")).toBeTruthy();
    });

    // Protected operator cannot be deleted, disabled, or demoted
    fireEvent.click(screen.getByRole("button", { name: "Edit @operator" }));
    const opDrawer = within(
      screen.getByLabelText("Edit settings for @operator")
    );
    expect(
      (
        opDrawer.getByRole("button", {
          name: "Delete @operator",
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);
    expect(
      (opDrawer.getByLabelText("Disable @operator") as HTMLInputElement)
        .disabled
    ).toBe(true);
    expect(
      (opDrawer.getByLabelText("Account role") as HTMLSelectElement).disabled
    ).toBe(true);

    // Self (current admin session) cannot be deleted, disabled, or demoted
    fireEvent.click(screen.getByRole("button", { name: "Edit @admin-user" }));
    const selfDrawer = within(
      screen.getByLabelText("Edit settings for @admin-user")
    );
    expect(
      (
        selfDrawer.getByRole("button", {
          name: "Delete @admin-user",
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);
    expect(
      (selfDrawer.getByLabelText("Disable @admin-user") as HTMLInputElement)
        .disabled
    ).toBe(true);

    // Regular user @alice can be deleted via typed-username <dialog>
    fireEvent.click(screen.getByRole("button", { name: "Edit @alice" }));
    const aliceDrawer = within(
      screen.getByLabelText("Edit settings for @alice")
    );
    fireEvent.click(
      aliceDrawer.getByRole("button", { name: "Delete @alice" })
    );

    const dialog = screen.getByRole("dialog", {
      name: "Permanently delete user",
    });
    const inDialog = within(dialog);
    const confirmInput = inDialog.getByPlaceholderText("alice");
    const confirmBtn = inDialog.getByRole("button", {
      name: "Permanently delete",
    }) as HTMLButtonElement;

    // Disabled until exact match
    expect(confirmBtn.disabled).toBe(true);

    fireEvent.change(confirmInput, { target: { value: "alic" } });
    expect(confirmBtn.disabled).toBe(true);

    fireEvent.change(confirmInput, { target: { value: "ALICE" } });
    expect(confirmBtn.disabled).toBe(true);

    fireEvent.change(confirmInput, { target: { value: "alice" } });
    expect(confirmBtn.disabled).toBe(false);

    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(deleteRequests).toHaveLength(1);
    });

    expect(deleteRequests[0].url).toBe(
      `/api/v1/admin/users/${encodeURIComponent(ALICE_PRINCIPAL)}`
    );
    expect(deleteRequests[0].body).toEqual({
      confirm_username: "alice",
      confirm: true,
    });

    await waitFor(() => {
      expect(screen.queryByText("@alice")).toBeNull();
      expect(screen.getByText(/Permanently deleted @alice/i)).toBeTruthy();
    });
  });
});

describe("AdminApprovals — Router Approvals queue, scoped pending state, and empty state", () => {
  it("approves and declines with per-row scoped pending state while keeping sibling rows interactive", async () => {
    let resolveApprove: ((res: Response) => void) | null = null;
    const postedDecisions: Array<{
      url: string;
      body: Record<string, unknown>;
    }> = [];

    const mockFetch: typeof fetch = vi.fn((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/approvals") && method === "GET") {
        return Promise.resolve(jsonResponse({ approvals: makeApprovals() }));
      }
      if (url.endsWith("/admin/approvals/apr-1") && method === "POST") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        postedDecisions.push({ url, body });
        return new Promise<Response>((resolveFn) => {
          resolveApprove = resolveFn;
        });
      }
      if (url.endsWith("/admin/approvals/apr-2") && method === "POST") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        postedDecisions.push({ url, body });
        return Promise.resolve(
          jsonResponse({
            ...makeApprovals()[1],
            status: "declined",
            reason: body.reason,
            decided_at: "2026-12-26T12:20:00Z",
          })
        );
      }
      return Promise.resolve(jsonResponse({ error: "not_found" }, 404));
    });

    const onPendingCountChange = vi.fn();
    const { context } = makeContext(mockFetch);
    render(
      <AdminApprovals
        context={context}
        onPendingCountChange={onPendingCountChange}
      />
    );

    await waitFor(() => {
      expect(screen.getByText("apr-1")).toBeTruthy();
      expect(screen.getByText("apr-2")).toBeTruthy();
    });
    expect(onPendingCountChange).toHaveBeenCalledWith(2);

    // Enter note for apr-1 and start approving (stays pending until promise resolves)
    fireEvent.change(screen.getByLabelText("Operator note for apr-1"), {
      target: { value: "Scoped to primary and fast models" },
    });
    const approveApr1 = screen.getByRole("button", {
      name: "Approve router request apr-1 for @alice",
    }) as HTMLButtonElement;
    const declineApr1 = screen.getByRole("button", {
      name: "Decline router request apr-1 for @alice",
    }) as HTMLButtonElement;
    const approveApr2 = screen.getByRole("button", {
      name: "Approve router request apr-2 for @bob",
    }) as HTMLButtonElement;
    const declineApr2 = screen.getByRole("button", {
      name: "Decline router request apr-2 for @bob",
    }) as HTMLButtonElement;

    fireEvent.click(approveApr1);

    // apr-1 controls are busy/disabled, while sibling apr-2 remains fully enabled
    await waitFor(() => {
      expect(approveApr1.disabled).toBe(true);
      expect(approveApr1.getAttribute("aria-busy")).toBe("true");
      expect(declineApr1.disabled).toBe(true);
    });
    expect(approveApr2.disabled).toBe(false);
    expect(declineApr2.disabled).toBe(false);

    // Decline sibling apr-2 while apr-1 is still in-flight
    fireEvent.change(screen.getByLabelText("Operator note for apr-2"), {
      target: { value: "Use bench default quota first" },
    });
    fireEvent.click(declineApr2);

    await waitFor(() => {
      expect(postedDecisions).toHaveLength(2);
    });

    // Resolve apr-1 approval
    resolveApprove!(
      jsonResponse({
        ...makeApprovals()[0],
        status: "approved",
        approved_models: ["anvil/llm.primary", "anvil/llm.fast"],
        reason: "Scoped to primary and fast models",
        decided_at: "2026-12-26T12:21:00Z",
      })
    );

    await waitFor(() => {
      expect(screen.getByText("No pending router approvals")).toBeTruthy();
      expect(screen.getByText("Recent decisions")).toBeTruthy();
    });

    expect(postedDecisions[0]).toEqual({
      url: "/api/v1/admin/approvals/apr-1",
      body: {
        decision: "approve",
        reason: "Scoped to primary and fast models",
        approved_models: ["anvil/llm.primary", "anvil/llm.fast"],
      },
    });
    expect(postedDecisions[1]).toEqual({
      url: "/api/v1/admin/approvals/apr-2",
      body: {
        decision: "decline",
        reason: "Use bench default quota first",
      },
    });
    await waitFor(() => {
      expect(onPendingCountChange).toHaveBeenLastCalledWith(0);
    });
  });

  it("renders a clean empty state when the approval queue is empty", async () => {
    const mockFetch: typeof fetch = vi.fn(async () =>
      jsonResponse({ approvals: [] })
    );
    const { context } = makeContext(mockFetch);
    render(<AdminApprovals context={context} />);

    await waitFor(() => {
      expect(screen.getByText("No pending router approvals")).toBeTruthy();
    });
    expect(screen.queryByText("Recent decisions")).toBeNull();
  });
});

describe("403 Access-Denied Guard — zero user or approval records exposed", () => {
  it("blocks non-admin sessions immediately without calling /admin/users or /admin/approvals", () => {
    const mockFetch: typeof fetch = vi.fn(async () =>
      jsonResponse({ users: makeUsers() })
    );
    const memberSession = makeSession({
      principal: ALICE_PRINCIPAL,
      username: "alice",
      role: "member",
    });

    const { context, navigate } = makeContext(mockFetch, memberSession);
    const { unmount } = render(<AdminUsers context={context} />);

    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.getByText("Access denied")).toBeTruthy();
    expect(screen.queryByText("@operator")).toBeNull();
    expect(mockFetch).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole("button", { name: "Return to Active Bench" })
    );
    expect(navigate).toHaveBeenCalledWith("active");
    unmount();

    render(<AdminApprovals context={context} />);
    expect(screen.getByText("Access denied")).toBeTruthy();
    expect(screen.queryByText("apr-1")).toBeNull();
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("clears previously loaded user records immediately when GET /api/v1/admin/users returns 403", async () => {
    let callCount = 0;
    const mockFetch: typeof fetch = vi.fn(async () => {
      callCount += 1;
      if (callCount === 1) {
        return jsonResponse({ users: makeUsers() });
      }
      return jsonResponse({ error: "admin_required" }, 403);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    // Trigger refresh -> backend returns 403; cached records must be wiped completely
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(screen.queryByText("@alice")).toBeNull();
    expect(screen.queryByText("@operator")).toBeNull();
    expect(screen.queryByText("alice@example.test")).toBeNull();
    expect(screen.queryByText(ALICE_PRINCIPAL)).toBeNull();
  });

  it("clears previously loaded approval records immediately when GET /api/v1/admin/approvals returns 403", async () => {
    let callCount = 0;
    const mockFetch: typeof fetch = vi.fn(async () => {
      callCount += 1;
      if (callCount === 1) {
        return jsonResponse({ approvals: makeApprovals() });
      }
      return jsonResponse({ error: "admin_required" }, 403);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminApprovals context={context} />);

    await waitFor(() => {
      expect(screen.getByText("apr-1")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(screen.queryByText("apr-1")).toBeNull();
    expect(screen.queryByText("apr-2")).toBeNull();
    expect(screen.queryByText("@alice")).toBeNull();
    expect(screen.queryByText("anvil/llm.primary")).toBeNull();
  });

  it("keeps Access denied latched when a late GET /admin/users resolves after a mutation 403 (F1)", async () => {
    let getCount = 0;
    let resolveLateGet: ((res: Response) => void) | null = null;
    let lateGetSignal: AbortSignal | null | undefined;

    const mockFetch: typeof fetch = vi.fn((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/users") && method === "GET") {
        getCount += 1;
        if (getCount === 1) {
          return Promise.resolve(jsonResponse({ users: makeUsers() }));
        }
        lateGetSignal = init?.signal;
        return new Promise<Response>((resolveFn) => {
          resolveLateGet = resolveFn;
        });
      }
      if (url.includes("/admin/users/") && method === "PATCH") {
        return Promise.resolve(jsonResponse({ error: "admin_required" }, 403));
      }
      return Promise.resolve(jsonResponse({ error: "not_found" }, 404));
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    // Open drawer, make a dirty edit, start Refresh (in-flight GET), then Save (returns 403)
    fireEvent.click(screen.getByRole("button", { name: "Edit @alice" }));
    const inDrawer = within(screen.getByLabelText("Edit settings for @alice"));
    fireEvent.click(inDrawer.getByLabelText("Grant router:inference for @alice"));

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(resolveLateGet).not.toBeNull();
    });

    fireEvent.click(
      inDrawer.getByRole("button", { name: "Save changes for @alice" })
    );

    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(lateGetSignal?.aborted).toBe(true);

    // Even if the late GET ignores AbortSignal and resolves with user records, Access denied stays latched
    await act(async () => {
      resolveLateGet!(jsonResponse({ users: makeUsers() }));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText("Access denied")).toBeTruthy();
    expect(screen.queryByText("@alice")).toBeNull();
    expect(screen.queryByText("@operator")).toBeNull();
  });

  it("keeps Access denied latched when a late GET /admin/approvals resolves after a decision 403 (F2)", async () => {
    let getCount = 0;
    let resolveLateGet: ((res: Response) => void) | null = null;
    let lateGetSignal: AbortSignal | null | undefined;

    const mockFetch: typeof fetch = vi.fn((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/approvals") && method === "GET") {
        getCount += 1;
        if (getCount === 1) {
          return Promise.resolve(jsonResponse({ approvals: makeApprovals() }));
        }
        lateGetSignal = init?.signal;
        return new Promise<Response>((resolveFn) => {
          resolveLateGet = resolveFn;
        });
      }
      if (url.endsWith("/admin/approvals/apr-1") && method === "POST") {
        return Promise.resolve(jsonResponse({ error: "admin_required" }, 403));
      }
      return Promise.resolve(jsonResponse({ error: "not_found" }, 404));
    });

    const { context } = makeContext(mockFetch);
    render(<AdminApprovals context={context} />);

    await waitFor(() => {
      expect(screen.getByText("apr-1")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(resolveLateGet).not.toBeNull();
    });

    fireEvent.click(
      screen.getByRole("button", {
        name: "Approve router request apr-1 for @alice",
      })
    );

    await waitFor(() => {
      expect(screen.getByText("Access denied")).toBeTruthy();
    });
    expect(lateGetSignal?.aborted).toBe(true);

    await act(async () => {
      resolveLateGet!(jsonResponse({ approvals: makeApprovals() }));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText("Access denied")).toBeTruthy();
    expect(screen.queryByText("apr-1")).toBeNull();
    expect(screen.queryByText("@alice")).toBeNull();
  });

  it("does not turn external Refresh changes into dirty drawer drafts or revert untouched fields (F3)", async () => {
    let getCount = 0;
    const patchBodies: Array<Record<string, unknown>> = [];

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/users") && method === "GET") {
        getCount += 1;
        const list = makeUsers();
        if (getCount >= 2) {
          list[2] = {
            ...list[2],
            role: "admin",
            grants: ["bench:member", "router:inference"],
          };
        }
        return jsonResponse({ users: list });
      }
      if (url.includes("/admin/users/") && method === "PATCH") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        patchBodies.push(body);
        return jsonResponse({
          ...makeUsers()[2],
          role: "admin",
          grants: (body.grants as string[]) ?? [
            "bench:member",
            "router:inference",
          ],
        });
      }
      return jsonResponse({ error: "not_found" }, 404);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    // Open @alice drawer without editing anything
    fireEvent.click(screen.getByRole("button", { name: "Edit @alice" }));
    const drawer = screen.getByLabelText("Edit settings for @alice");
    const inDrawer = within(drawer);
    const saveBtn = inDrawer.getByRole("button", {
      name: "Save changes for @alice",
    }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(true);

    // Refresh brings external server changes (role -> admin, added router:inference)
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(
        (inDrawer.getByLabelText("Account role") as HTMLSelectElement).value
      ).toBe("admin");
    });

    // Untouched drawer remains pristine (Save still disabled)
    expect(saveBtn.disabled).toBe(true);
    expect(
      (
        inDrawer.getByLabelText(
          "Grant router:inference for @alice"
        ) as HTMLInputElement
      ).checked
    ).toBe(true);

    // Editing only grants sends only grants without reverting externally changed role
    fireEvent.click(
      inDrawer.getByLabelText("Grant memory:personal for @alice")
    );
    expect(saveBtn.disabled).toBe(false);
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(patchBodies).toHaveLength(1);
    });
    expect(patchBodies[0]).toEqual({
      grants: ["bench:member", "router:inference", "memory:personal"],
    });
  });

  it("discards stale Refresh GETs that resolve after Approve/Decline or user mutations (F4)", async () => {
    let getCount = 0;
    let resolveStaleGet: ((res: Response) => void) | null = null;

    const mockFetch: typeof fetch = vi.fn((input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/approvals") && method === "GET") {
        getCount += 1;
        if (getCount === 1) {
          return Promise.resolve(
            jsonResponse({ approvals: [makeApprovals()[0]] })
          );
        }
        return new Promise<Response>((resolveFn) => {
          resolveStaleGet = resolveFn;
        });
      }
      if (url.endsWith("/admin/approvals/apr-1") && method === "POST") {
        return Promise.resolve(
          jsonResponse({
            ...makeApprovals()[0],
            status: "approved",
            approved_models: ["anvil/llm.primary", "anvil/llm.fast"],
            decided_at: "2026-12-26T12:25:00Z",
          })
        );
      }
      return Promise.resolve(jsonResponse({ error: "not_found" }, 404));
    });

    const { context } = makeContext(mockFetch);
    render(<AdminApprovals context={context} />);

    await waitFor(() => {
      expect(screen.getByText("apr-1")).toBeTruthy();
    });

    // Start Refresh GET, then approve apr-1 before the GET resolves
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(resolveStaleGet).not.toBeNull();
    });

    fireEvent.click(
      screen.getByRole("button", {
        name: "Approve router request apr-1 for @alice",
      })
    );

    await waitFor(() => {
      expect(screen.getByText("No pending router approvals")).toBeTruthy();
    });

    // Late Refresh resolving with stale pending status must be ignored
    await act(async () => {
      resolveStaleGet!(jsonResponse({ approvals: [makeApprovals()[0]] }));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText("No pending router approvals")).toBeTruthy();
    expect(
      screen.queryByRole("button", {
        name: "Approve router request apr-1 for @alice",
      })
    ).toBeNull();
  });

  it("keeps + Create user disabled while initial directory load is pending or failed (r2 F1)", async () => {
    let resolveInitialGet: ((res: Response) => void) | null = null;
    let callCount = 0;

    const mockFetch: typeof fetch = vi.fn(() => {
      callCount += 1;
      if (callCount === 1) {
        return new Promise<Response>((resolveFn) => {
          resolveInitialGet = resolveFn;
        });
      }
      if (callCount === 2) {
        return Promise.resolve(
          jsonResponse({ error: "backend_unavailable" }, 503)
        );
      }
      return Promise.resolve(jsonResponse({ users: makeUsers() }));
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    const createBtn = screen.getByRole("button", {
      name: "+ Create user",
    }) as HTMLButtonElement;
    // Disabled while initial directory GET is still pending
    expect(createBtn.disabled).toBe(true);

    // Initial GET fails with 503 -> + Create user remains disabled and no false empty state
    await act(async () => {
      resolveInitialGet!(jsonResponse({ error: "backend_unavailable" }, 503));
      await Promise.resolve();
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByText("User directory unavailable")).toBeTruthy();
    });
    expect(createBtn.disabled).toBe(true);
    expect(screen.queryByText("No user accounts found")).toBeNull();

    // Retry fails once more -> still disabled
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(callCount).toBe(2);
    });
    expect(createBtn.disabled).toBe(true);

    // Retry succeeds -> + Create user unlocks
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });
    expect(createBtn.disabled).toBe(false);
  });

  it("preserves concurrent server grant additions across Refresh + Save via per-grant deltas (r2 F2)", async () => {
    let getCount = 0;
    const patchBodies: Array<Record<string, unknown>> = [];

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/users") && method === "GET") {
        getCount += 1;
        const list = makeUsers();
        if (getCount >= 2) {
          // Concurrent admin added router:inference on the server
          list[2] = {
            ...list[2],
            grants: ["bench:member", "router:inference"],
          };
        }
        return jsonResponse({ users: list });
      }
      if (url.includes("/admin/users/") && method === "PATCH") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        patchBodies.push(body);
        return jsonResponse({
          ...makeUsers()[2],
          grants: body.grants as string[],
        });
      }
      return jsonResponse({ error: "not_found" }, 404);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminUsers context={context} />);

    await waitFor(() => {
      expect(screen.getByText("@alice")).toBeTruthy();
    });

    // Open @alice drawer and locally add memory:personal
    fireEvent.click(screen.getByRole("button", { name: "Edit @alice" }));
    const inDrawer = within(screen.getByLabelText("Edit settings for @alice"));
    fireEvent.click(
      inDrawer.getByLabelText("Grant memory:personal for @alice")
    );

    // Refresh pulls concurrent server grant addition (router:inference)
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => {
      expect(
        (
          inDrawer.getByLabelText(
            "Grant router:inference for @alice"
          ) as HTMLInputElement
        ).checked
      ).toBe(true);
    });
    // Local delta (memory:personal) is also preserved
    expect(
      (
        inDrawer.getByLabelText(
          "Grant memory:personal for @alice"
        ) as HTMLInputElement
      ).checked
    ).toBe(true);

    // Save merges local delta onto fresh server grants without revoking router:inference
    fireEvent.click(
      inDrawer.getByRole("button", { name: "Save changes for @alice" })
    );
    await waitFor(() => {
      expect(patchBodies).toHaveLength(1);
    });
    expect(patchBodies[0]).toEqual({
      grants: ["bench:member", "router:inference", "memory:personal"],
    });
  });

  it("never renders misleading affirmative empty states when initial load fails (F5, F6)", async () => {
    const mockFetch: typeof fetch = vi.fn(async () =>
      jsonResponse({ error: "backend_unavailable" }, 503)
    );
    const { context } = makeContext(mockFetch);

    const { unmount } = render(<AdminUsers context={context} />);
    await waitFor(() => {
      expect(screen.getByText("User directory unavailable")).toBeTruthy();
    });
    expect(screen.queryByText("No user accounts found")).toBeNull();
    unmount();

    render(<AdminApprovals context={context} />);
    await waitFor(() => {
      expect(screen.getByText("Approval queue unavailable")).toBeTruthy();
    });
    expect(screen.queryByText("No pending router approvals")).toBeNull();
  });

  it("handles prototype-named approval IDs safely via Map state (F7)", async () => {
    const protoApproval: RouterApprovalRequest = {
      approval_id: "constructor",
      principal: ALICE_PRINCIPAL,
      username: "alice",
      requested_models: ["anvil/llm.primary"],
      status: "pending",
      created_at: "2026-12-26T09:15:00Z",
    };

    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/admin/approvals") && method === "GET") {
        return jsonResponse({ approvals: [protoApproval] });
      }
      if (url.endsWith("/admin/approvals/constructor") && method === "POST") {
        return jsonResponse({ ...protoApproval, status: "approved" });
      }
      return jsonResponse({ error: "not_found" }, 404);
    });

    const { context } = makeContext(mockFetch);
    render(<AdminApprovals context={context} />);

    await waitFor(() => {
      expect(screen.getByText("constructor")).toBeTruthy();
    });

    const approveBtn = screen.getByRole("button", {
      name: "Approve router request constructor for @alice",
    }) as HTMLButtonElement;
    expect(approveBtn.disabled).toBe(false);
    fireEvent.click(approveBtn);

    await waitFor(() => {
      expect(screen.getByText("No pending router approvals")).toBeTruthy();
    });
  });

  it("enforces zero external CDNs and >= 12px typography (resolving var(--text-*) tokens) in AdminUsers.css (F8)", () => {
    const css = readFileSync(
      resolve(process.cwd(), "src/views/AdminUsers.css"),
      "utf8"
    );
    const tokensCss = readFileSync(
      resolve(process.cwd(), "src/styles/tokens.css"),
      "utf8"
    );
    expect(css).not.toMatch(/https?:\/\//i);
    expect(css).not.toMatch(/@import\s+url/i);

    const tokenPxMap = new Map<string, number>();
    for (const match of tokensCss.matchAll(
      /(--text-[a-z0-9-]+)\s*:\s*(\d+(?:\.\d+)?)px\s*;/gi
    )) {
      tokenPxMap.set(match[1], Number.parseFloat(match[2]));
    }
    expect(tokenPxMap.size).toBeGreaterThan(0);

    const fontSizeDecls = [...css.matchAll(/font-size:\s*([^;]+);/gi)].map(
      (m) => m[1].trim()
    );
    expect(fontSizeDecls.length).toBeGreaterThan(0);

    for (const decl of fontSizeDecls) {
      const varMatch = decl.match(/^var\((--text-[a-z0-9-]+)\)$/i);
      const pxMatch = decl.match(/^(\d+(?:\.\d+)?)px$/i);
      const resolvedPx = varMatch
        ? tokenPxMap.get(varMatch[1])
        : pxMatch
          ? Number.parseFloat(pxMatch[1])
          : undefined;
      expect(resolvedPx).toBeDefined();
      expect(resolvedPx!).toBeGreaterThanOrEqual(12);
    }
  });
});
