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
  ApiError,
  type BenchResponse,
  type CapabilitiesResponse,
  type RouterKeySummary,
  type SessionResponse,
} from "../api";
import type { WorkspaceSlotContext } from "../App";
import {
  Capabilities,
  areModelSetsEqual,
  isSafeCapabilityUrl,
  normalizeModelSet,
  type CapabilitiesProps,
} from "./Capabilities";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const SAMPLE_SESSION: SessionResponse = {
  principal: "human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  username: "alice",
  role: "admin",
  csrf_token: "csrf-synthetic-token",
  expires_at: "2026-12-27T00:00:00Z",
};

const SAMPLE_BENCH: BenchResponse = {
  principal: SAMPLE_SESSION.principal,
  username: "alice",
  role: "admin",
  track: "guest",
  sandbox_id: "sbx-alice-01",
  status: "ready",
  open_url: "https://bench.example.test/_runtime/",
  storage: {
    used_bytes: 1_500_000_000,
    limit_bytes: 17_179_869_184,
    used_inodes: 12_400,
    limit_inodes: 524_288,
  },
  runtime: {
    adapter: "pi-roam",
    version: "1.11.0",
    image_current: true,
    toolchains: ["go", "node", "rust"],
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
};

const KEY_ALPHA: RouterKeySummary = {
  key_id: "rk-alpha-01",
  label: "Workstation CLI",
  allowed_models: ["deepseek/v4.1", "qwen/qwen3-coder"],
  status: "active",
  created_at: "2026-12-25T10:00:00Z",
  last_used_at: "2026-12-26T08:30:00Z",
};

const KEY_BETA: RouterKeySummary = {
  key_id: "rk-beta-02",
  label: "CI Runner",
  allowed_models: ["deepseek/v4.1"],
  status: "active",
  created_at: "2026-12-25T11:00:00Z",
};

const SAMPLE_CAPABILITIES: CapabilitiesResponse & {
  device_login?: { enabled?: boolean; status?: string; url?: string };
  cli_enabled?: boolean;
} = {
  memory_enrolled: true,
  memory_bank_id: "bank-alice-01",
  available_models: [
    "anthropic/claude-sonnet-4",
    "deepseek/v4.1",
    "openai/gpt-5.4",
    "qwen/qwen3-coder",
  ],
  router_keys: [KEY_ALPHA, KEY_BETA],
  device_login_url: "https://auth.example.test/device",
  account_url: "https://auth.example.test/settings/security",
  cli_download_url: "https://bench.example.test/downloads/anvil-bench",
  cli_enabled: true,
  device_login: {
    enabled: true,
    status: "enabled",
    url: "https://auth.example.test/device",
  },
};

function createContext(
  getMyCapabilitiesImpl: () => Promise<CapabilitiesResponse>
): {
  context: WorkspaceSlotContext;
  navigate: ReturnType<typeof vi.fn>;
  notify: ReturnType<typeof vi.fn>;
  getMyCapabilities: ReturnType<typeof vi.fn>;
} {
  const api = new AnvilApiClient({
    fetchImpl: vi.fn() as unknown as typeof fetch,
  });
  const getMyCapabilities = vi.fn(getMyCapabilitiesImpl);
  api.getMyCapabilities =
    getMyCapabilities as unknown as AnvilApiClient["getMyCapabilities"];

  const navigate = vi.fn();
  const notify = vi.fn();
  const context: WorkspaceSlotContext = {
    api,
    session: SAMPLE_SESSION,
    bench: SAMPLE_BENCH,
    benches: null,
    activeBenchId: SAMPLE_BENCH.sandbox_id,
    theme: "light",
    navigate,
    selectBench: vi.fn().mockResolvedValue(true),
    refreshBench: vi.fn().mockResolvedValue(undefined),
    notify,
  };
  return { context, navigate, notify, getMyCapabilities };
}

function renderCapabilities(
  props: Partial<CapabilitiesProps> = {},
  capPayload: () => Promise<CapabilitiesResponse> = () =>
    Promise.resolve(SAMPLE_CAPABILITIES)
) {
  const ctx = createContext(capPayload);
  const rendered = render(
    <Capabilities context={ctx.context} {...props} />
  );
  return { ...rendered, ...ctx };
}

describe("Capabilities helpers", () => {
  it("normalizes and compares /v1/models sets deterministically", () => {
    expect(
      normalizeModelSet([" qwen/qwen3-coder ", "deepseek/v4.1", "deepseek/v4.1", ""])
    ).toEqual(["deepseek/v4.1", "qwen/qwen3-coder"]);
    expect(
      areModelSetsEqual(
        ["qwen/qwen3-coder", "deepseek/v4.1"],
        ["deepseek/v4.1", "qwen/qwen3-coder", "deepseek/v4.1"]
      )
    ).toBe(true);
    expect(
      areModelSetsEqual(["deepseek/v4.1"], ["deepseek/v4.1", "openai/gpt-5.4"])
    ).toBe(false);
  });

  it("validates safe same-origin and HTTPS URLs while rejecting unsafe schemes", () => {
    expect(isSafeCapabilityUrl("/settings/security")).toBe(true);
    expect(isSafeCapabilityUrl("https://auth.example.test/security")).toBe(true);
    expect(isSafeCapabilityUrl("http://auth.example.test/security")).toBe(false);
    expect(isSafeCapabilityUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeCapabilityUrl("data:text/html,hi")).toBe(false);
    expect(isSafeCapabilityUrl("//evil.example.test/phish")).toBe(false);
    expect(isSafeCapabilityUrl("")).toBe(false);
  });
});

describe("Capabilities workspace", () => {
  it("supports accessible 4-tab keyboard arrow navigation and hides admin approvals", async () => {
    renderCapabilities();

    const tablist = await screen.findByRole("tablist", {
      name: /Capabilities sections/i,
    });
    const tabs = within(tablist).getAllByRole("tab");
    expect(tabs).toHaveLength(4);
    expect(tabs[0].getAttribute("aria-selected")).toBe("true");

    // Strictly personal: NO admin approvals queue here even for admin users
    await screen.findByRole("heading", { name: /Personal Router API Keys/i });
    expect(screen.queryByText(/Router Approvals/i)).toBeNull();
    expect(screen.queryByText(/pending approval/i)).toBeNull();

    // ArrowRight moves to Personal Memory
    fireEvent.keyDown(tabs[0], { key: "ArrowRight" });
    expect(tabs[1].getAttribute("aria-selected")).toBe("true");
    expect(screen.getByText(/Personal Memory Review/i)).toBeTruthy();

    // ArrowRight moves to CLI / SSH
    fireEvent.keyDown(tabs[1], { key: "ArrowRight" });
    expect(tabs[2].getAttribute("aria-selected")).toBe("true");
    expect(screen.getByText(/CLI & SSH Device Login/i)).toBeTruthy();

    // End jumps to Account
    fireEvent.keyDown(tabs[2], { key: "End" });
    expect(tabs[3].getAttribute("aria-selected")).toBe("true");
    expect(screen.getByText(/Identity Summary/i)).toBeTruthy();

    // Home jumps back to Router API Keys
    fireEvent.keyDown(tabs[3], { key: "Home" });
    expect(tabs[0].getAttribute("aria-selected")).toBe("true");
  });

  it("handles Router API Keys model search, filtered Select all/Clear, and /v1/models dirty tracking", async () => {
    const onUpdateRouterKeyModels = vi.fn().mockResolvedValue(undefined);
    renderCapabilities({ onUpdateRouterKeyModels });

    await screen.findByText(/Allowed \/v1\/models scope/i);
    const saveBtn = screen.getByRole("button", { name: /Save model scope/i });

    // Baseline is KEY_ALPHA: ["deepseek/v4.1", "qwen/qwen3-coder"] -> pristine
    expect(saveBtn).toHaveProperty("disabled", true);
    expect(screen.getByText("Pristine")).toBeTruthy();

    // Search for "openai" -> only openai/gpt-5.4 matches
    const searchInput = screen.getByLabelText(/Search \/v1\/models/i);
    fireEvent.change(searchInput, { target: { value: "openai" } });

    const modelList = screen.getByRole("list", {
      name: /Available \/v1\/models/i,
    });
    expect(within(modelList).getAllByRole("checkbox")).toHaveLength(1);

    // Select all filtered selects openai/gpt-5.4 while preserving deepseek + qwen
    fireEvent.click(screen.getByRole("button", { name: /^Select all$/i }));
    expect(screen.getByText("3 of 4 selected")).toBeTruthy();
    expect(screen.getByText("Unsaved changes")).toBeTruthy();
    expect(saveBtn).toHaveProperty("disabled", false);

    // Clear filtered removes ONLY openai/gpt-5.4 -> returns to pristine baseline!
    fireEvent.click(screen.getByRole("button", { name: /^Clear$/i }));
    expect(screen.getByText("2 of 4 selected")).toBeTruthy();
    expect(screen.getByText("Pristine")).toBeTruthy();
    expect(saveBtn).toHaveProperty("disabled", true);

    // Select openai/gpt-5.4 again and save
    fireEvent.click(screen.getByRole("button", { name: /^Select all$/i }));
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(onUpdateRouterKeyModels).toHaveBeenCalledWith({
        key_id: "rk-alpha-01",
        allowed_models: [
          "deepseek/v4.1",
          "openai/gpt-5.4",
          "qwen/qwen3-coder",
        ],
      });
    });

    await waitFor(() => {
      expect(saveBtn).toHaveProperty("disabled", true);
      expect(screen.getByText("Pristine")).toBeTruthy();
    });
  });

  it("shows one-time masked reveal on key creation and never re-shows after permanent dismiss", async () => {
    const plaintextSecret = "anv_synth_example_secret_9876543210";
    const onCreateRouterKey = vi.fn().mockResolvedValue({
      key: {
        key_id: "rk-new-99",
        label: "Laptop Dev",
        allowed_models: ["deepseek/v4.1", "qwen/qwen3-coder"],
        status: "active",
        created_at: "2026-12-26T12:00:00Z",
      },
      plaintext_key: plaintextSecret,
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    renderCapabilities({ onCreateRouterKey });
    await screen.findByLabelText(/New key label/i);

    fireEvent.change(screen.getByLabelText(/New key label/i), {
      target: { value: "Laptop Dev" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create API key/i }));

    // Masked by default
    const secretBox = await screen.findByTestId("one-time-key-value");
    expect(secretBox.textContent).not.toContain(plaintextSecret);
    expect(secretBox.textContent).toContain("••••");

    // Explicit Reveal toggle shows plaintext
    fireEvent.click(screen.getByRole("button", { name: /Reveal key/i }));
    expect(secretBox.textContent).toBe(plaintextSecret);

    // Copy copies plaintext
    fireEvent.click(screen.getByRole("button", { name: /Copy key/i }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(plaintextSecret);
    });

    // Dismiss permanently removes the card and never re-shows after tab switch
    fireEvent.click(
      screen.getByRole("button", { name: /Dismiss permanently/i })
    );
    expect(screen.queryByTestId("one-time-key-value")).toBeNull();
    expect(screen.queryByText(plaintextSecret)).toBeNull();

    // Switch to Account and back to Router API Keys -> still never re-shown
    fireEvent.click(screen.getByRole("tab", { name: /Account/i }));
    fireEvent.click(screen.getByRole("tab", { name: /Router API Keys/i }));
    expect(screen.queryByTestId("one-time-key-value")).toBeNull();
    expect(screen.queryByText(plaintextSecret)).toBeNull();
  });

  it("requires <dialog> confirmation to revoke a key with scoped per-key pending state", async () => {
    let resolveRevoke!: () => void;
    const onRevokeRouterKey = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveRevoke = resolve;
        })
    );

    renderCapabilities({ onRevokeRouterKey });
    await screen.findByText("Workstation CLI");

    const revokeAlphaBtn = screen.getByRole("button", {
      name: /Revoke router key Workstation CLI/i,
    });
    const revokeBetaBtn = screen.getByRole("button", {
      name: /Revoke router key CI Runner/i,
    });

    // Clicking Revoke opens <dialog> confirmation without invoking callback yet
    fireEvent.click(revokeAlphaBtn);
    expect(onRevokeRouterKey).not.toHaveBeenCalled();

    const confirmBtn = screen.getByRole("button", { name: /^Revoke key$/i });
    fireEvent.click(confirmBtn);

    expect(onRevokeRouterKey).toHaveBeenCalledWith("rk-alpha-01");

    // Scoped per-key pending state: Alpha is disabled/busy, Beta stays interactive
    await waitFor(() => {
      expect(revokeAlphaBtn).toHaveProperty("disabled", true);
      expect(revokeAlphaBtn.getAttribute("aria-busy")).toBe("true");
    });
    expect(revokeBetaBtn).toHaveProperty("disabled", false);

    // Finish revoke
    await act(async () => {
      resolveRevoke();
    });

    await waitFor(() => {
      expect(
        screen.queryByRole("button", {
          name: /Revoke router key Workstation CLI/i,
        })
      ).toBeNull();
    });
    expect(screen.getByText("revoked")).toBeTruthy();
  });

  it("preserves exact unsaved Personal Memory draft across visibilitychange and idle blur-lock", async () => {
    const onSaveMemoryDraft = vi.fn().mockResolvedValue(undefined);
    renderCapabilities({
      initialTab: "memory",
      memoryIdleTimeoutMs: 5000,
      onSaveMemoryDraft,
    });

    const textarea = (await screen.findByLabelText(
      /Memory review draft/i
    )) as HTMLTextAreaElement;

    const unsavedText =
      "Unsaved note: keep /sandbox/data intact across OpenShell upgrades.\nLine 2 verbatim.";
    fireEvent.change(textarea, { target: { value: unsavedText } });
    expect(textarea.value).toBe(unsavedText);

    // Simulate switching browser tabs (visibilitychange -> hidden -> visible)
    Object.defineProperty(document, "hidden", {
      value: true,
      configurable: true,
    });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });

    // Blur-lock overlay appears and protected container is aria-hidden + inert
    const lockOverlay = screen.getByRole("region", {
      name: /Memory review blur-lock/i,
    });
    expect(lockOverlay).toBeTruthy();
    const protectedWrap = textarea.closest(".cap-memory-protected");
    expect(protectedWrap?.classList.contains("is-blurred")).toBe(true);
    expect(protectedWrap?.getAttribute("aria-hidden")).toBe("true");
    expect(protectedWrap?.hasAttribute("inert")).toBe(true);

    // Return to browser tab
    Object.defineProperty(document, "hidden", {
      value: false,
      configurable: true,
    });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });

    // Unlock restores exact unsaved text verbatim
    fireEvent.click(screen.getByRole("button", { name: /^Unlock$/i }));
    expect(
      screen.queryByRole("region", { name: /Memory review blur-lock/i })
    ).toBeNull();
    const restoredTextarea = screen.getByLabelText(
      /Memory review draft/i
    ) as HTMLTextAreaElement;
    expect(restoredTextarea.value).toBe(unsavedText);

    // Save draft calls callback with exact verbatim text
    fireEvent.click(screen.getByRole("button", { name: /Save draft/i }));
    await waitFor(() => {
      expect(onSaveMemoryDraft).toHaveBeenCalledWith({
        bank_id: "bank-alice-01",
        content: unsavedText,
      });
    });
  });

  it("engages idle blur-lock after memoryIdleTimeoutMs while preserving unsaved draft", async () => {
    renderCapabilities({
      initialTab: "memory",
      memoryIdleTimeoutMs: 50,
    });

    const textarea = (await screen.findByLabelText(
      /Memory review draft/i
    )) as HTMLTextAreaElement;

    const draft = "Draft before idle timeout expires.";
    fireEvent.change(textarea, { target: { value: draft } });

    await waitFor(
      () => {
        expect(
          screen.getByRole("region", { name: /Memory review blur-lock/i })
        ).toBeTruthy();
      },
      { timeout: 1000 }
    );

    fireEvent.click(screen.getByRole("button", { name: /^Unlock$/i }));
    expect(
      (screen.getByLabelText(/Memory review draft/i) as HTMLTextAreaElement)
        .value
    ).toBe(draft);
  });

  it("renders CLI/SSH device-login status with synthetic bench.example.test and 127.0.0.1 only (zero localhost)", async () => {
    const { container } = renderCapabilities({ initialTab: "cli" });

    await screen.findByText(/CLI & SSH Device Login/i);
    expect(screen.getByText(/Device login: enabled/i)).toBeTruthy();

    const fullText = container.textContent ?? "";
    expect(fullText).toContain("https://bench.example.test");
    expect(fullText).toContain("anvil-bench init");
    expect(fullText).toContain("anvil-bench doctor");
    expect(fullText).toContain("127.0.0.1:18468");
    expect(fullText.toLowerCase()).not.toContain("localhost");
  });

  it("renders Account identity summary and enforces safe HTTPS/same-origin URL validation", async () => {
    renderCapabilities({ initialTab: "account" });

    await screen.findByText(/Identity Summary/i);
    expect(screen.getByText("@alice")).toBeTruthy();
    expect(screen.getByText(/human:0123456789abcdef…/i)).toBeTruthy();

    const securityLink = screen.getByRole("link", {
      name: /Manage password & passkeys/i,
    });
    expect(securityLink.getAttribute("href")).toBe(
      "https://auth.example.test/settings/security"
    );
    expect(securityLink.getAttribute("rel")).toBe("noopener noreferrer");

    // Re-render with an unsafe javascript: URL -> must NOT render clickable link
    cleanup();
    renderCapabilities({ initialTab: "account" }, () =>
      Promise.resolve({
        ...SAMPLE_CAPABILITIES,
        account_url: "javascript:alert(1)",
      })
    );

    await screen.findByText(/Identity Summary/i);
    expect(
      screen.queryByRole("link", { name: /Manage password & passkeys/i })
    ).toBeNull();
    expect(
      screen.getByText(/failed same-origin\/HTTPS URL validation/i)
    ).toBeTruthy();
  });

  it("renders clear recovery cards on HTTP 403 and HTTP 503 without showing empty states", async () => {
    // 403 Forbidden
    const { navigate } = renderCapabilities({}, () =>
      Promise.reject(
        new ApiError(
          403,
          "forbidden",
          "You do not have permission to view Capabilities."
        )
      )
    );

    await screen.findByText(/Capabilities unavailable/i);
    expect(screen.getByText("HTTP 403")).toBeTruthy();
    expect(
      screen.getByText(/You do not have permission to view Capabilities/i)
    ).toBeTruthy();
    expect(screen.queryByText(/No personal router keys yet/i)).toBeNull();

    fireEvent.click(
      screen.getByRole("button", { name: /Back to Active Bench/i })
    );
    expect(navigate).toHaveBeenCalledWith("active");

    // 503 Service Unavailable
    cleanup();
    renderCapabilities({}, () =>
      Promise.reject(
        new ApiError(
          503,
          "backend_unavailable",
          "The bench control service is temporarily unavailable."
        )
      )
    );

    await screen.findByText(/Capabilities unavailable/i);
    expect(screen.getByText("HTTP 503")).toBeTruthy();
    expect(
      screen.getByText(/temporarily unavailable/i)
    ).toBeTruthy();
  });

  it("F1: disables model scope controls and Edit scope while a save is in flight", async () => {
    let resolveSave!: () => void;
    const onUpdateRouterKeyModels = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveSave = resolve;
        })
    );

    renderCapabilities({ onUpdateRouterKeyModels });
    await screen.findByText(/Allowed \/v1\/models scope/i);

    // Toggle openai/gpt-5.4 and click Save
    const checkbox = screen.getByLabelText("openai/gpt-5.4") as HTMLInputElement;
    fireEvent.click(checkbox);
    const saveBtn = screen.getByRole("button", { name: /Save model scope/i });
    fireEvent.click(saveBtn);

    // While saving: checkboxes, Select all/Clear, and Edit scope buttons are disabled
    await waitFor(() => {
      expect(checkbox.disabled).toBe(true);
      expect(
        (screen.getByRole("button", { name: /^Select all$/i }) as HTMLButtonElement)
          .disabled
      ).toBe(true);
      expect(
        (
          screen.getByRole("button", {
            name: /Edit model scope for CI Runner/i,
          }) as HTMLButtonElement
        ).disabled
      ).toBe(true);
    });

    await act(async () => {
      resolveSave();
    });

    await waitFor(() => {
      expect(checkbox.disabled).toBe(false);
      expect(
        (
          screen.getByRole("button", {
            name: /Edit model scope for CI Runner/i,
          }) as HTMLButtonElement
        ).disabled
      ).toBe(false);
    });
  });

  it("F2: excludes revoked keys on load and reassigns selection after revoking the active key", async () => {
    // 1. All keys revoked on initial load -> none selected, Save disabled
    renderCapabilities({}, () =>
      Promise.resolve({
        ...SAMPLE_CAPABILITIES,
        router_keys: [{ ...KEY_ALPHA, status: "revoked" }],
      })
    );
    await screen.findByText(/Allowed \/v1\/models scope/i);
    expect(
      screen.queryByText(/Editing scope for "Workstation CLI"/i)
    ).toBeNull();
    expect(
      (
        screen.getByRole("button", {
          name: /Save model scope/i,
        }) as HTMLButtonElement
      ).disabled
    ).toBe(true);

    // 2. Revoking currently selected active key switches editor to next active key
    cleanup();
    const onRevokeRouterKey = vi.fn().mockResolvedValue(undefined);
    renderCapabilities({ onRevokeRouterKey });
    await screen.findByText(/Editing scope for "Workstation CLI"/i);

    fireEvent.click(
      screen.getByRole("button", { name: /Revoke router key Workstation CLI/i })
    );
    fireEvent.click(screen.getByRole("button", { name: /^Revoke key$/i }));

    await waitFor(() => {
      expect(
        screen.getByText(/Editing scope for "CI Runner"/i)
      ).toBeTruthy();
    });
    expect(screen.getByText("1 of 4 selected")).toBeTruthy();
  });

  it("F3: handles Go nil-slice null allowed_models and available_models without crashing", async () => {
    renderCapabilities({}, () =>
      Promise.resolve({
        ...SAMPLE_CAPABILITIES,
        available_models: null as unknown as string[],
        router_keys: [
          {
            ...KEY_ALPHA,
            allowed_models: null as unknown as string[],
          },
        ],
      })
    );

    await screen.findByText(/No \/v1\/models available/i);
    expect(screen.getByText("Workstation CLI")).toBeTruthy();
    expect(screen.getByText("0 models")).toBeTruthy();
  });

  it("F5 & F6: handles uppercase HTTPS links and blocks creating a second key while oneTimeReveal is undismissed", async () => {
    const onCreateRouterKey = vi.fn().mockResolvedValue({
      key: {
        key_id: "rk-f6-01",
        label: "First Key",
        allowed_models: ["deepseek/v4.1", "qwen/qwen3-coder"],
        status: "active",
        created_at: "2026-12-26T12:10:00Z",
      },
      plaintext_key: "anv_synth_first_key_000001",
    });

    renderCapabilities({ onCreateRouterKey }, () =>
      Promise.resolve({
        ...SAMPLE_CAPABILITIES,
        account_url: "HTTPS://auth.example.test/settings",
      })
    );

    await screen.findByLabelText(/New key label/i);
    fireEvent.change(screen.getByLabelText(/New key label/i), {
      target: { value: "First Key" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create API key/i }));

    await screen.findByTestId("one-time-key-value");
    fireEvent.change(screen.getByLabelText(/New key label/i), {
      target: { value: "Second Key" },
    });
    const createBtn = screen.getByRole("button", {
      name: /Create API key/i,
    }) as HTMLButtonElement;
    expect(createBtn.disabled).toBe(true);
    expect(
      screen.getByText(/Dismiss the current one-time key reveal above/i)
    ).toBeTruthy();

    // Switch to Account tab -> uppercase HTTPS link opens in new tab safely
    fireEvent.click(screen.getByRole("tab", { name: /Account/i }));
    const link = screen.getByRole("link", {
      name: /Manage password & passkeys/i,
    });
    expect(link.getAttribute("target")).toBe("_blank");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
  });

  it("r2 F1: disables Revoke during scope save and ignores stale scope save if key becomes revoked concurrently", async () => {
    let resolveSave!: (value: RouterKeySummary) => void;
    const onUpdateRouterKeyModels = vi.fn(
      () =>
        new Promise<RouterKeySummary>((resolve) => {
          resolveSave = resolve;
        })
    );

    let callCount = 0;
    renderCapabilities({ onUpdateRouterKeyModels }, () => {
      callCount += 1;
      if (callCount === 1) {
        return Promise.resolve(SAMPLE_CAPABILITIES);
      }
      // Second load (Refresh) returns KEY_ALPHA as revoked
      return Promise.resolve({
        ...SAMPLE_CAPABILITIES,
        router_keys: [{ ...KEY_ALPHA, status: "revoked" }, KEY_BETA],
      });
    });

    await screen.findByText(/Allowed \/v1\/models scope/i);
    const checkbox = screen.getByLabelText("openai/gpt-5.4") as HTMLInputElement;
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: /Save model scope/i }));

    // Revoke button for KEY_ALPHA is disabled while its scope save is in flight
    const revokeAlphaBtn = screen.getByRole("button", {
      name: /Revoke router key Workstation CLI/i,
    }) as HTMLButtonElement;
    await waitFor(() => {
      expect(revokeAlphaBtn.disabled).toBe(true);
    });

    // Concurrently refresh -> KEY_ALPHA is now revoked on the server
    fireEvent.click(screen.getByRole("button", { name: /^Refresh$/i }));
    await waitFor(() => {
      expect(screen.getByText("revoked")).toBeTruthy();
      expect(
        screen.queryByRole("button", {
          name: /Revoke router key Workstation CLI/i,
        })
      ).toBeNull();
    });

    // Now the stale scope save resolves with status: "active" -> must NOT revive KEY_ALPHA!
    await act(async () => {
      resolveSave({
        ...KEY_ALPHA,
        status: "active",
        allowed_models: [
          "deepseek/v4.1",
          "openai/gpt-5.4",
          "qwen/qwen3-coder",
        ],
      });
    });

    expect(screen.getByText("revoked")).toBeTruthy();
    expect(
      screen.queryByRole("button", {
        name: /Revoke router key Workstation CLI/i,
      })
    ).toBeNull();
    expect(screen.getByText(/Editing scope for "CI Runner"/i)).toBeTruthy();
  });

  it("T904: wires all 4 mutations and initial getMyMemory load directly to context.api with zero override props", async () => {
    const ctx = createContext(() => Promise.resolve(SAMPLE_CAPABILITIES));

    const getMyMemorySpy = vi
      .spyOn(ctx.context.api, "getMyMemory")
      .mockResolvedValue({
        bank_id: "bank-alice-01",
        enrolled: true,
        content: "Initial server memory profile.",
        updated_at: "2026-12-26T10:00:00Z",
      });

    const createKeySpy = vi
      .spyOn(ctx.context.api, "createRouterKey")
      .mockResolvedValue({
        key: {
          key_id: "rk-live-01",
          label: "Live CLI Key",
          allowed_models: ["deepseek/v4.1", "qwen/qwen3-coder"],
          status: "active",
          created_at: "2026-12-26T13:00:00Z",
        },
        plaintext_key: "anv_synth_live_secret_12345678",
      });

    const updateModelsSpy = vi
      .spyOn(ctx.context.api, "updateRouterKeyModels")
      .mockResolvedValue({
        key_id: "rk-live-01",
        label: "Live CLI Key",
        allowed_models: [
          "deepseek/v4.1",
          "openai/gpt-5.4",
          "qwen/qwen3-coder",
        ],
        status: "active",
        created_at: "2026-12-26T13:00:00Z",
      });

    const revokeKeySpy = vi
      .spyOn(ctx.context.api, "revokeRouterKey")
      .mockResolvedValue({ key_id: "rk-live-01", status: "revoked" });

    const updateMemorySpy = vi
      .spyOn(ctx.context.api, "updateMyMemory")
      .mockResolvedValue({
        bank_id: "bank-alice-01",
        enrolled: true,
        content: "Updated server memory profile.",
        updated_at: "2026-12-26T13:05:00Z",
      });

    // Render with ZERO override props (matching production <App />)
    render(<Capabilities context={ctx.context} />);

    // 1. getMyMemory called automatically on load
    await waitFor(() => {
      expect(getMyMemorySpy).toHaveBeenCalledTimes(1);
    });

    // 2. createRouterKey via context.api
    fireEvent.change(screen.getByLabelText(/New key label/i), {
      target: { value: "Live CLI Key" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create API key/i }));

    await waitFor(() => {
      expect(createKeySpy).toHaveBeenCalledWith({
        label: "Live CLI Key",
        allowed_models: ["deepseek/v4.1", "qwen/qwen3-coder"],
      });
    });
    expect(await screen.findByTestId("one-time-key-value")).toBeTruthy();

    // 3. updateRouterKeyModels via context.api
    fireEvent.click(screen.getByLabelText("openai/gpt-5.4"));
    fireEvent.click(screen.getByRole("button", { name: /Save model scope/i }));
    await waitFor(() => {
      expect(updateModelsSpy).toHaveBeenCalledWith("rk-live-01", {
        allowed_models: [
          "deepseek/v4.1",
          "openai/gpt-5.4",
          "qwen/qwen3-coder",
        ],
      });
    });

    // 4. revokeRouterKey via context.api
    fireEvent.click(
      screen.getByRole("button", { name: /Revoke router key Live CLI Key/i })
    );
    fireEvent.click(screen.getByRole("button", { name: /^Revoke key$/i }));
    await waitFor(() => {
      expect(revokeKeySpy).toHaveBeenCalledWith("rk-live-01");
    });

    // 5. Personal Memory tab shows server-loaded draft & saves via context.api.updateMyMemory
    fireEvent.click(screen.getByRole("tab", { name: /Personal Memory/i }));
    const textarea = (await screen.findByLabelText(
      /Memory review draft/i
    )) as HTMLTextAreaElement;
    expect(textarea.value).toBe("Initial server memory profile.");

    fireEvent.change(textarea, {
      target: { value: "Updated server memory profile." },
    });
    fireEvent.click(screen.getByRole("button", { name: /Save draft/i }));
    await waitFor(() => {
      expect(updateMemorySpy).toHaveBeenCalledWith({
        bank_id: "bank-alice-01",
        content: "Updated server memory profile.",
      });
    });
  });
});
