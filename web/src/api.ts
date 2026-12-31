/**
 * Typed CSRF-aware Control API client for anvil-bench api (/api/v1/*).
 * Matches contracts/control-api.v1.json and internal/api/*.go.
 * Zero hardcoded secrets; surfaces plain-language user messages for 403/503/401.
 */

export const API_BASE_PATH = "/api/v1";
export const CSRF_HEADER_NAME = "X-Anvil-CSRF-Token";
export const CSRF_COOKIE_NAME = "__Host-anvil-csrf";

export type UserRole = "member" | "admin";

export interface SessionResponse {
  principal: string;
  username: string;
  role: UserRole;
  sid?: string;
  epoch?: string;
  session_exp?: number;
  csrf_token: string;
  expires_at: string;
}

export interface SignOutResponse {
  signed_out: boolean;
  logout_url?: string;
}

export interface StorageMetrics {
  used_bytes: number;
  limit_bytes: number;
  used_inodes: number;
  limit_inodes: number;
}

export interface RuntimeCapabilityFlags {
  embedded_viewport: boolean;
  deep_link_conversation: boolean;
  native_swarm_board: boolean;
  guest_invites: boolean;
  host_managed_guests?: boolean;
  state_unavailable?: boolean;
  theme_sync: boolean;
}

export interface RuntimeUICapabilities {
  adapter: string;
  display_name: string;
  version: string;
  embed_url: string;
  capabilities: RuntimeCapabilityFlags;
}

export interface RuntimeInfo {
  adapter: string;
  version: string;
  image_current: boolean;
  toolchains: string[];
  ui: RuntimeUICapabilities;
}

export interface BenchCapabilities {
  inference_attached: boolean;
  memory_enrolled: boolean;
  internet_egress: boolean;
}

export interface BenchResponse {
  principal: string;
  username: string;
  role: UserRole;
  track: string;
  sandbox_id: string;
  status: string;
  provisioning_stage?: string;
  open_url: string;
  storage: StorageMetrics;
  runtime: RuntimeInfo;
  capabilities: BenchCapabilities;
}

export interface BenchEvent {
  event: string;
  sandbox_id: string;
  stage: string;
  step: number;
  total_steps: number;
  message: string;
}

export interface BenchSummary {
  sandbox_id: string;
  owner_principal: string;
  owner_username: string;
  track: string;
  status: string;
  relationship: "owner" | "collaborator";
  switch_path: string;
  storage?: StorageMetrics;
  toolchains?: string[];
}

export interface InviteRecord {
  invite_id: string;
  sandbox_id: string;
  join_path: string;
  label?: string;
  created_at: string;
  expires_at: string;
  max_uses: number;
  uses: number;
}

export type ChannelAccessLevel = "read" | "post" | "agents";
export interface ChannelInvite {
  channel_access?: ChannelAccessLevel;
  until_revoked?: boolean;
  invite_id:string;
  sandbox_id:string;
  channel_id:string;
  recipient:string;
  owner_username:string;
  expires_at:string;
  outgoing?:boolean;
}
export interface ChatLocation {
  parent: string;
  bench: string;
  channel: string;
  invitation?: string;
}

export interface BenchesResponse {
  chat_resume?: ChatLocation;
  collaborators?: Record<string, string>;
  channel_invites?:ChannelInvite[];
  active_sandbox_id?: string;
  owned: BenchSummary[];
  invited: BenchSummary[];
  invites: InviteRecord[];
}

export interface CreateInviteRequest {
  channel_access?: ChannelAccessLevel;
  channel_expiry?: string;
  channel_id?:string;
  recipient?:string;
  label?: string;
  ttl_seconds?: number;
  max_uses?: number;
}

export interface RouterKeySummary {
  key_id: string;
  label: string;
  allowed_models: string[];
  status: string;
  created_at: string;
  last_used_at?: string;
}

export interface CapabilitiesResponse {
  memory_enrolled: boolean;
  memory_bank_id?: string;
  available_models: string[];
  router_keys: RouterKeySummary[];
  device_login_url?: string;
  account_url?: string;
  cli_download_url?: string;
}

export interface CreateRouterKeyRequest {
  label: string;
  allowed_models: string[];
}

export interface CreateRouterKeyResponse {
  key: RouterKeySummary;
  plaintext_key: string;
}

export interface UpdateRouterKeyModelsRequest {
  allowed_models: string[];
}

export interface RevokeRouterKeyResponse {
  key_id: string;
  status: string;
}

export interface MemoryProfileResponse {
  bank_id?: string;
  enrolled: boolean;
  content: string;
  updated_at?: string;
}

export interface UpdateMemoryProfileRequest {
  bank_id?: string;
  content: string;
}

export type BoardPostKind =
  | "message"
  | "brief"
  | "decision"
  | "review"
  | "budget"
  | "system";

export interface CreateBoardPostRequest {
  body: string;
  kind?: BoardPostKind;
  request_id: string;
}

export interface SwarmMemberBudgetPatch {
  thinking?: string;
  participation?: string;
  guestParticipationLimit?: string;
  responseLength?: string;
  cooldownSeconds?: number;
  askFollowUps?: boolean;
  instructions?: string;
  trigger?: string;
  contextTokens?: number;
  memoryMessages?: number;
  workTools?: string[];
  lifetimeMinutes?: number;
  allowedProviders?: string[];
  allowed_providers?: string[];
  maxTokens?: number;
  max_tokens?: number;
  onLimit?: "pause" | "fallback-local";
  on_limit?: "pause" | "fallback-local";
}

export interface MutateSwarmMemberRequest {
  enabled?: boolean;
  specialty?: string;
  action:
    | "join"
    | "set_owner_budgets"
    | "hire"
    | "pause"
    | "resume"
    | "archive"
    | "restore"
    | "set_model"
    | "update"
    | "update_budget";
  name?: string;
  member?: string;
  memberName?: string;
  roleId?: string;
  role_id?: string;
  workspaceMode?: "inherit" | "branch" | "share";
  workspace_mode?: "inherit" | "branch" | "share";
  worktreePath?: string | null;
  worktree_path?: string | null;
  conversation?: string | null;
  model?: string | null;
  budget?: SwarmMemberBudgetPatch;
  meteredOptIn?: boolean;
  metered_opt_in?: boolean;
  force?: boolean;
  request_id?: string;
  requestId?: string;
}

export interface AdminUser {
  principal: string;
  username: string;
  email: string;
  role: UserRole;
  track?: string;
  grants: string[];
  disabled: boolean;
  protected?: boolean;
  sandbox_id?: string;
  password_setup_requested?: boolean;
  created_at: string;
}

export interface AdminUsersResponse {
  connect_enrollment?: boolean;
  users: AdminUser[];
}

export interface CreateUserRequest {
  username: string;
  email: string;
  role: UserRole;
  grants: string[];
  send_password_setup_email: boolean;
}

export interface UpdateUserRequest {
  role?: UserRole;
  grants?: string[];
  disabled?: boolean;
}

export interface DeleteUserRequest {
  confirm_username: string;
  confirm?: boolean;
}

export interface RouterApprovalRequest {
  approval_id: string;
  principal: string;
  username: string;
  requested_models: string[];
  approved_models?: string[];
  reason?: string;
  status: string;
  created_at: string;
  decided_at?: string;
  decided_by?: string;
}

export interface AdminApprovalsResponse {
  approvals: RouterApprovalRequest[];
}

export interface ApprovalDecisionRequest {
  decision: "approve" | "decline";
  reason?: string;
  approved_models?: string[];
}

export interface FleetCapacity {
  active_guests: number;
  max_sandboxes: number;
  data_free_bytes: number;
  data_min_free_bytes: number;
}

export interface FleetEdgeStatus {
  telemetry_unavailable?: boolean;
  tunnel_healthy: boolean;
  active_connectors: number;
  caddy_leaf_expires_in_seconds: number;
  connect_gateway_cert_expires_in_seconds: number;
  authelia_healthy: boolean;
  proxy_healthy: boolean;
  provisioner_healthy: boolean;
  egress_proxy_healthy: boolean;
}

export interface FleetSandbox {
  sandbox_id: string;
  username: string;
  role: UserRole;
  phase: string;
  port: number;
  disk_used_bytes: number;
  disk_limit_bytes: number;
  inodes_used: number;
  inodes_limit: number;
  memory_attached: boolean;
  image_current: boolean;
  active_ws_connections: number;
}

export interface FleetResponse {
  capacity: FleetCapacity;
  edge: FleetEdgeStatus;
  sandboxes: FleetSandbox[];
}

export type SandboxAction = "start" | "stop" | "revoke" | "upgrade";

export interface SandboxActionRequest {
  action: SandboxAction;
  confirm: true;
}

export interface SandboxActionResponse {
  sandbox_id: string;
  action: SandboxAction;
  status: string;
  message?: string;
}

export interface HealthProbeResult {
  error_code?: string;
  name: string;
  status: string;
  message?: string;
  checked_at?: string;
  latency_ms?: number;
}

export interface BackupHealthSummary {
  healthy: boolean;
  method?: string;
  last_snapshot_id?: string;
  last_snapshot_at?: string;
  last_verified_at?: string;
  status: string;
  preserves_data_dir?: boolean;
}

export interface AdminHealthResponse {
  status: string;
  checked_at: string;
  probes: HealthProbeResult[];
  backup?: BackupHealthSummary;
}

export type RuntimeBridgeMessage =
  | { type: "anvil:theme"; payload: { theme: "vellum" | "night" } }
  | { type: "anvil:open-conversation"; payload: { conversationKey: string } }
  | { type: "anvil:focus-worktree"; payload: { path: string; branch?: string } }
  | {
      type: "runtime:ready";
      payload: {
        adapter: string;
        version: string;
        capabilities: Partial<RuntimeCapabilityFlags>;
      };
    }
  | {
      type: "runtime:active-context";
      payload: { title: string; conversationKey: string };
    }
  | {
      type: "runtime:connection";
      payload: { state: "connected" | "reconnecting" | "offline" };
    };

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly userMessage: string;
  readonly retryAfterSeconds?: number;

  constructor(
    status: number,
    code: string,
    userMessage: string,
    retryAfterSeconds?: number
  ) {
    super(userMessage);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.userMessage = userMessage;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

/**
 * Translates HTTP status codes and structured backend error codes into calm,
 * plain-language diagnostics with a clear next action (zero raw snake_case).
 */
export function mapPlainLanguageError(
  status: number,
  code?: string,
  retryAfterSeconds?: number
): string {
  const normalized = (code ?? "").toLowerCase();

  if (status === 401) {
    return "Your Anvil Bench session has expired. Sign in again to continue.";
  }

  if (status === 403) {
    if (normalized === "admin_required") {
      return "Administrator privileges are required to view or modify the Operator Console.";
    }
    if (normalized.startsWith("csrf")) {
      return "Your security token expired or did not match this session. Refresh the page and try again.";
    }
    if (normalized === "revoked") {
      return "Your session has been revoked by an operator. Sign in again to start a new session.";
    }
    if (normalized === "cannot_modify_self") {
      return "You cannot disable or change the role of your own active account.";
    }
    if (normalized === "cannot_delete_self") {
      return "You cannot delete your own active account.";
    }
    if (normalized === "protected_principal") {
      return "This protected operator account cannot be modified, disabled, or deleted from the console.";
    }
    return "You do not have permission to perform this action.";
  }

  if (status === 503) {
    if (normalized === "replay_cache_full") {
      const waitHint = retryAfterSeconds
        ? ` Wait ${retryAfterSeconds} seconds and retry.`
        : " Wait a few seconds and retry.";
      return `The authentication service is temporarily busy.${waitHint}`;
    }
    if (normalized === "backend_unavailable") {
      return "The bench control service is temporarily unavailable. Your workspace volume is safe; retry in a moment.";
    }
    return "Anvil Bench is temporarily unavailable. Please wait a moment and try again.";
  }

  if (status === 404) {
    return "The requested resource could not be found.";
  }

  if (status === 409) {
    return "That request conflicts with the current state. Refresh and try again.";
  }

  if (status === 400) {
    if (normalized === "confirmation_mismatch") {
      return "The confirmation text did not match. Check the spelling and try again.";
    }
    return "Some fields in that request were invalid. Review the form and try again.";
  }

  if (status === 429) {
    if (normalized === "replay_quota_exceeded") {
      const waitHint = retryAfterSeconds
        ? ` Wait ${retryAfterSeconds} seconds and try again.`
        : " Wait a few seconds and try again.";
      return `Too many active identity requests were sent for this session.${waitHint}`;
    }
    return "Too many requests were sent in a short window. Pause briefly and try again.";
  }

  if (status >= 500) {
    return "An unexpected control-plane error occurred. Retry in a moment or check Operator Health.";
  }

  return "The request could not be completed. Check your connection and try again.";
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined" || !document.cookie) {
    return null;
  }
  const prefix = `${name}=`;
  const parts = document.cookie.split(";");
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

function isMutatingMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return (
    upper === "POST" ||
    upper === "PATCH" ||
    upper === "PUT" ||
    upper === "DELETE"
  );
}

export interface BenchScopedRequestOptions {
  benchId?: string | null;
  signal?: AbortSignal;
}

function resolveBenchScopedArgs(
  signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
  benchIdArg?: string | null
): { signal?: AbortSignal; benchId?: string } {
  if (
    signalOrOptions &&
    typeof signalOrOptions === "object" &&
    !("aborted" in signalOrOptions)
  ) {
    const rawBenchId = signalOrOptions.benchId ?? benchIdArg ?? undefined;
    const trimmed = typeof rawBenchId === "string" ? rawBenchId.trim() : "";
    return {
      signal: signalOrOptions.signal,
      benchId: trimmed || undefined,
    };
  }
  const trimmed = typeof benchIdArg === "string" ? benchIdArg.trim() : "";
  return {
    signal: signalOrOptions as AbortSignal | undefined,
    benchId: trimmed || undefined,
  };
}

function appendQueryParams(
  path: string,
  params: Record<string, string | undefined | null>
): string {
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (typeof value === "string" && value.trim()) {
      sp.set(key, value.trim());
    }
  }
  const qs = sp.toString();
  if (!qs) return path;
  return `${path}${path.includes("?") ? "&" : "?"}${qs}`;
}

const RECOVERABLE_CSRF_ERROR_CODES = new Set([
  "csrf_missing",
  "csrf_invalid",
  "csrf_expired",
]);

interface CsrfTokenBox {
  token: string | null;
  guard?: { session: SessionResponse; invalidate: () => void };
}

function normalizeBenchId(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed || null;
}

export interface AnvilApiClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  defaultBenchId?: string | null;
  /** @internal Shared CSRF token box for bench-scoped client views. */
  _csrfBox?: CsrfTokenBox;
}

export class AnvilApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly csrfBox: CsrfTokenBox;
  private readonly defaultBenchId: string | null;

  constructor(options: AnvilApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? API_BASE_PATH).replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl ?? ((...args) => fetch(...args));
    this.csrfBox = options._csrfBox ?? { token: null };
    this.defaultBenchId = normalizeBenchId(options.defaultBenchId);
  }

  /**
   * Returns a bench-scoped client view sharing this client's fetch transport
   * and CSRF token state while defaulting optional ?bench_id= parameters.
   */
  forBench(benchId: string | null | undefined): AnvilApiClient {
    const normalized = normalizeBenchId(benchId);
    if (normalized === this.defaultBenchId) {
      return this;
    }
    return new AnvilApiClient({
      baseUrl: this.baseUrl,
      fetchImpl: this.fetchImpl,
      defaultBenchId: normalized,
      _csrfBox: this.csrfBox,
    });
  }

  // Scoped clients share this guard with the shell, including CSRF refreshes.
  watchSession(session: SessionResponse, invalidate: () => void) {
    const guard = { session, invalidate };
    this.csrfBox.guard = guard;
    return () => {
      if (this.csrfBox.guard === guard) delete this.csrfBox.guard;
    };
  }

  // The control API reserves "revoked" for a revoked session. A channel
  // permission denial ("forbidden") leaves other memberships intact.
  handleAccessDenial(status: number, code: string, sessionRequest = false) {
    if (status === 401 || (status === 403 &&
        (code === "revoked" || code === "admin_required" || sessionRequest))) {
      this.csrfBox.guard?.invalidate();
    }
  }

  getDefaultBenchId(): string | null {
    return this.defaultBenchId;
  }

  getCsrfToken(): string | null {
    return this.csrfBox.token ?? readCookie(CSRF_COOKIE_NAME);
  }

  setCsrfToken(token: string | null): void {
    this.csrfBox.token = token && token.trim() ? token.trim() : null;
  }

  clearCsrfToken(): void {
    this.csrfBox.token = null;
  }

  private effectiveBenchId(explicit?: string | null): string | undefined {
    const normalized = normalizeBenchId(explicit);
    if (normalized) return normalized;
    return this.defaultBenchId ?? undefined;
  }

  benchEventsUrl(benchId?: string | null): string {
    return appendQueryParams(`${this.baseUrl}/me/bench/events`, {
      bench_id: this.effectiveBenchId(benchId),
    });
  }

  swarmBoardEventsUrl(swarmId: string, benchId?: string | null): string {
    return appendQueryParams(
      `${this.baseUrl}/me/swarms/${encodeURIComponent(swarmId)}/board/events`,
      { bench_id: this.effectiveBenchId(benchId) }
    );
  }

  getSession(signal?: AbortSignal): Promise<SessionResponse> {
    return this.bootstrapSession(signal);
  }

  async bootstrapSession(signal?: AbortSignal): Promise<SessionResponse> {
    const guard = this.csrfBox.guard;
    const session = await this.request<SessionResponse>("GET", "/me/session", {
      signal,
    });
    if (
      !session ||
      typeof session !== "object" ||
      typeof session.principal !== "string" ||
      typeof session.username !== "string" ||
      (session.role !== "member" && session.role !== "admin")
    ) {
      throw new ApiError(
        200,
        "invalid_response",
        "Anvil Bench returned an invalid session payload. Refresh the page and try again."
      );
    }
    if (guard && guard !== this.csrfBox.guard) {
      throw new ApiError(401, "session_changed", "Your session changed. Sign in again.");
    }
    const previous = guard?.session;
    if (previous && (previous.principal !== session.principal || previous.role !== session.role ||
        previous.sid !== session.sid || previous.epoch !== session.epoch)) {
      guard.invalidate();
      throw new ApiError(401, "session_changed", "Your session changed. Sign in again.");
    }
    if (session.csrf_token) {
      this.setCsrfToken(session.csrf_token);
    }
    return session;
  }

  async signOut(signal?: AbortSignal): Promise<SignOutResponse> {
    const resp = await this.request<SignOutResponse>("POST", "/me/signout", {
      signal,
    });
    if (!resp || typeof resp !== "object" || resp.signed_out !== true) {
      throw new ApiError(
        200,
        "invalid_response",
        "Anvil Bench returned an invalid sign-out response. Refresh the page and try again."
      );
    }
    this.clearCsrfToken();
    return resp;
  }

  /**
   * Same-origin cookie handoff for in-shell bench switching.
   * Synchronizes __Host-roam-target on bench-proxy without navigating the shell
   * top-level frame away from /#active.
   * Ignores ONLY 404 (standalone bench-api mode where bench-proxy is absent);
   * fails closed on 5xx, 429, 400, 401, 403, and network errors to prevent
   * split-brain state between the shell and /_runtime/ iframe.
   */
  async primeSwitchTarget(
    switchPath: string,
    signal?: AbortSignal
  ): Promise<void> {
    if (
      !switchPath.startsWith("/_anvil/mine") &&
      !switchPath.startsWith("/_anvil/switch/")
    ) {
      return;
    }
    const target = appendQueryParams(switchPath, { return_to: "/_runtime/" });
    let response: Response;
    try {
      response = await this.fetchImpl(target, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        signal,
      });
    } catch (err) {
      if (
        signal?.aborted ||
        (err instanceof Error && err.name === "AbortError")
      ) {
        throw signal?.reason ?? err;
      }
      throw new ApiError(
        0,
        "network_error",
        "Unable to reach Anvil Bench to switch active runtime context. Check your network connection and try again."
      );
    }

    if (response.ok || response.status === 404) {
      return;
    }

    let errorCode = `http_${response.status}`;
    try {
      const parsed = (await response.json()) as { error?: unknown };
      if (typeof parsed.error === "string" && parsed.error.trim()) {
        errorCode = parsed.error.trim();
      }
    } catch {
      // Ignore non-JSON error body.
    }

    const retryAfterRaw = response.headers.get("Retry-After");
    const retryAfterSeconds = retryAfterRaw
      ? Number.parseInt(retryAfterRaw, 10)
      : undefined;
    const validRetryAfter =
      retryAfterSeconds !== undefined && Number.isFinite(retryAfterSeconds)
        ? retryAfterSeconds
        : undefined;

    throw new ApiError(
      response.status,
      errorCode,
      mapPlainLanguageError(response.status, errorCode, validRetryAfter),
      validRetryAfter
    );
  }

  async getMyBench(
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<BenchResponse> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    const bench = await this.request<BenchResponse>(
      "GET",
      appendQueryParams("/me/bench", {
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { signal }
    );
    const runtimeUi = bench?.runtime?.ui;
    const storage = bench?.storage;
    if (
      !bench ||
      typeof bench !== "object" ||
      typeof bench.sandbox_id !== "string" ||
      typeof bench.status !== "string" ||
      typeof bench.username !== "string" ||
      !storage ||
      typeof storage !== "object" ||
      typeof storage.used_bytes !== "number" ||
      typeof storage.limit_bytes !== "number" ||
      typeof storage.used_inodes !== "number" ||
      typeof storage.limit_inodes !== "number" ||
      !bench.runtime ||
      typeof bench.runtime !== "object" ||
      typeof bench.runtime.adapter !== "string" ||
      !runtimeUi ||
      typeof runtimeUi !== "object" ||
      typeof runtimeUi.display_name !== "string" ||
      typeof runtimeUi.version !== "string" ||
      typeof runtimeUi.embed_url !== "string"
    ) {
      throw new ApiError(
        200,
        "invalid_response",
        "Anvil Bench returned an invalid bench payload. Refresh the page and try again."
      );
    }
    return bench;
  }

  async listMyBenches(signal?: AbortSignal): Promise<BenchesResponse> {
    const data = await this.request<BenchesResponse>("GET", "/me/benches", {
      signal,
    });
    const isValidSummary = (item: unknown): boolean =>
      Boolean(
        item &&
          typeof item === "object" &&
          typeof (item as BenchSummary).sandbox_id === "string" &&
          typeof (item as BenchSummary).owner_username === "string" &&
          typeof (item as BenchSummary).status === "string" &&
          typeof (item as BenchSummary).switch_path === "string"
      );

    if (
      !data ||
      typeof data !== "object" ||
      !Array.isArray(data.owned) ||
      !Array.isArray(data.invited) ||
      !Array.isArray(data.invites) ||
      !data.owned.every(isValidSummary) ||
      !data.invited.every(isValidSummary)
    ) {
      throw new ApiError(
        200,
        "invalid_response",
        "Anvil Bench returned an invalid benches payload. Refresh the page and try again."
      );
    }
    return data;
  }

  removeCollaborator(principal: string): Promise<{ removed: boolean }> {
    if (!/^human:[a-f0-9]{64}$/.test(principal)) throw new Error("Invalid collaborator");
    return this.request("DELETE", "/me/benches/collaborators/" + principal);
  }

  joinBench(joinPath: string): Promise<{ sandbox_id: string }> {
    return this.request("POST", "/me/benches/join", { body: { join_path: joinPath } });
  }

  createInvite(
    body: CreateInviteRequest = {},
    signal?: AbortSignal
  ): Promise<InviteRecord> {
    return this.request<InviteRecord>("POST", "/me/invites", { body, signal });
  }

  revokeInvite(inviteId: string, signal?: AbortSignal): Promise<void> {
    return this.request<void>(
      "DELETE",
      `/me/invites/${encodeURIComponent(inviteId)}`,
      { signal, expectBody: false }
    );
  }

  getMyCapabilities(signal?: AbortSignal): Promise<CapabilitiesResponse> {
    return this.request<CapabilitiesResponse>("GET", "/me/capabilities", {
      signal,
    });
  }

  createRouterKey(
    body: CreateRouterKeyRequest,
    signal?: AbortSignal
  ): Promise<CreateRouterKeyResponse> {
    return this.request<CreateRouterKeyResponse>(
      "POST",
      "/me/capabilities/router-keys",
      { body, signal }
    );
  }

  updateRouterKeyModels(
    keyId: string,
    body: UpdateRouterKeyModelsRequest,
    signal?: AbortSignal
  ): Promise<RouterKeySummary> {
    return this.request<RouterKeySummary>(
      "PATCH",
      `/me/capabilities/router-keys/${encodeURIComponent(keyId)}`,
      { body, signal }
    );
  }

  revokeRouterKey(
    keyId: string,
    signal?: AbortSignal
  ): Promise<RevokeRouterKeyResponse> {
    return this.request<RevokeRouterKeyResponse>(
      "DELETE",
      `/me/capabilities/router-keys/${encodeURIComponent(keyId)}`,
      { signal }
    );
  }

  getMyMemory(signal?: AbortSignal): Promise<MemoryProfileResponse> {
    return this.request<MemoryProfileResponse>(
      "GET",
      "/me/capabilities/memory",
      { signal }
    );
  }

  updateMyMemory(
    body: UpdateMemoryProfileRequest,
    signal?: AbortSignal
  ): Promise<MemoryProfileResponse> {
    return this.request<MemoryProfileResponse>(
      "PUT",
      "/me/capabilities/memory",
      { body, signal }
    );
  }

  listStatePrds<T = unknown>(
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "GET",
      appendQueryParams("/me/state/prds", {
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { signal }
    );
  }

  getStatePrds<T = unknown>(
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    return this.listStatePrds<T>(signalOrOptions, benchId);
  }

  listStateTasks<T = unknown>(
    prdId?: string,
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "GET",
      appendQueryParams("/me/state/tasks", {
        prd: prdId,
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { signal }
    );
  }

  getStateTasks<T = unknown>(
    prdId?: string,
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    return this.listStateTasks<T>(prdId, signalOrOptions, benchId);
  }

  listSwarms<T = unknown>(
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "GET",
      appendQueryParams("/me/swarms", {
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { signal }
    );
  }

  channelProject<T>(channel: string, body?: object, signal?: AbortSignal): Promise<T> {
    return this.request<T>(body ? "POST" : "GET", appendQueryParams(
      `/me/swarms/${encodeURIComponent(channel)}/project`, { bench_id: this.effectiveBenchId() }
    ), { body, signal });
  }

  channelFile(channel:string,file:string):Promise<{type:string;name:string;data:string}> {
    return this.request("GET",appendQueryParams(`/me/swarms/${encodeURIComponent(channel)}/project`,{ bench_id:this.effectiveBenchId(),file }));
  }

  workspaceFolders(directory: string, name?: string, signal?: AbortSignal): Promise<{ directory: string; folders: string[] }> {
    return this.request(name === undefined ? "GET" : "POST", appendQueryParams("/me/swarms", {
      bench_id: this.effectiveBenchId(), directory: name === undefined ? directory : undefined,
    }), { signal, body: name === undefined ? undefined : { action: "mkdir", directory, name } });
  }

  createChannel(id: string, goal: string, parentDirectory?: string): Promise<unknown> {
    return this.request("POST", appendQueryParams("/me/swarms", {
      bench_id: this.effectiveBenchId(),
    }), { body: { id, goal, parentDirectory } });
  }

  listSwarmBoards<T = unknown>(
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    return this.listSwarms<T>(signalOrOptions, benchId);
  }

  getSwarmBoard<T = unknown>(
    swarmId: string,
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "GET",
      appendQueryParams(`/me/swarms/${encodeURIComponent(swarmId)}`, {
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { signal }
    );
  }

  postBoardMessage<T = unknown>(
    swarmId: string,
    body: CreateBoardPostRequest,
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "POST",
      appendQueryParams(
        `/me/swarms/${encodeURIComponent(swarmId)}/board/posts`,
        { bench_id: this.effectiveBenchId(resolvedBenchId) }
      ),
      { body, signal }
    );
  }

  mutateSwarmMember<T = unknown>(
    swarmId: string,
    body: MutateSwarmMemberRequest,
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "POST",
      appendQueryParams(`/me/swarms/${encodeURIComponent(swarmId)}/members`, {
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { body, signal }
    );
  }

  getSwarmReplay<T = unknown>(
    swarmId: string,
    signalOrOptions?: AbortSignal | BenchScopedRequestOptions,
    benchId?: string | null
  ): Promise<T> {
    const { signal, benchId: resolvedBenchId } = resolveBenchScopedArgs(
      signalOrOptions,
      benchId
    );
    return this.request<T>(
      "GET",
      appendQueryParams(`/me/swarms/${encodeURIComponent(swarmId)}/replay`, {
        bench_id: this.effectiveBenchId(resolvedBenchId),
      }),
      { signal }
    );
  }

  listAdminUsers(signal?: AbortSignal): Promise<AdminUsersResponse> {
    return this.request<AdminUsersResponse>("GET", "/admin/users", { signal });
  }

  createAdminUser(
    body: CreateUserRequest,
    signal?: AbortSignal
  ): Promise<AdminUser> {
    return this.request<AdminUser>("POST", "/admin/users", { body, signal });
  }

  updateAdminUser(
    principal: string,
    body: UpdateUserRequest,
    signal?: AbortSignal
  ): Promise<AdminUser> {
    return this.request<AdminUser>(
      "PATCH",
      `/admin/users/${encodeURIComponent(principal)}`,
      { body, signal }
    );
  }

  deleteAdminUser(
    principal: string,
    body: DeleteUserRequest,
    signal?: AbortSignal
  ): Promise<void> {
    return this.request<void>(
      "DELETE",
      `/admin/users/${encodeURIComponent(principal)}`,
      { body, signal, expectBody: false }
    );
  }

  listAdminApprovals(signal?: AbortSignal): Promise<AdminApprovalsResponse> {
    return this.request<AdminApprovalsResponse>("GET", "/admin/approvals", {
      signal,
    });
  }

  decideAdminApproval(
    approvalId: string,
    body: ApprovalDecisionRequest,
    signal?: AbortSignal
  ): Promise<RouterApprovalRequest> {
    return this.request<RouterApprovalRequest>(
      "POST",
      `/admin/approvals/${encodeURIComponent(approvalId)}`,
      { body, signal }
    );
  }

  getAdminFleet(signal?: AbortSignal): Promise<FleetResponse> {
    return this.request<FleetResponse>("GET", "/admin/fleet", { signal });
  }

  runSandboxAction(
    sandboxId: string,
    body: SandboxActionRequest,
    signal?: AbortSignal
  ): Promise<SandboxActionResponse> {
    return this.request<SandboxActionResponse>(
      "POST",
      `/admin/sandboxes/${encodeURIComponent(sandboxId)}/action`,
      { body, signal }
    );
  }

  getAdminHealth(signal?: AbortSignal): Promise<AdminHealthResponse> {
    return this.request<AdminHealthResponse>("GET", "/admin/health", {
      signal,
    });
  }

  async request<T>(
    method: string,
    path: string,
    options: {
      body?: unknown;
      signal?: AbortSignal;
      expectBody?: boolean;
      _csrfRetried?: boolean;
    } = {}
  ): Promise<T> {
    const guard = this.csrfBox.guard;
    const upperMethod = method.toUpperCase();
    const mutating = isMutatingMethod(upperMethod);
    const expectBody = options.expectBody ?? true;

    if (mutating && !this.getCsrfToken()) {
      await this.bootstrapSession(options.signal);
    }

    const headers = new Headers({
      Accept: "application/json",
    });

    if (mutating) {
      const token = this.getCsrfToken();
      if (token) {
        headers.set(CSRF_HEADER_NAME, token);
      }
    }

    let serializedBody: string | undefined;
    if (options.body !== undefined) {
      headers.set("Content-Type", "application/json");
      serializedBody = JSON.stringify(options.body);
    }

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: upperMethod,
        // Background requests share a 64 KiB browser quota. Normal saves,
        // including large escaped JSON bodies, use ordinary fetch.
        keepalive: path === "/me/chat-state" && typeof document !== "undefined" &&
          document.hidden && new TextEncoder().encode(serializedBody).length <= 48 * 1024,
        headers,
        body: serializedBody,
        credentials: "same-origin",
        cache: "no-store",
        signal: options.signal,
      });
    } catch (err) {
      if (
        options.signal?.aborted ||
        (err instanceof Error && err.name === "AbortError")
      ) {
        throw options.signal?.reason ?? err;
      }
      throw new ApiError(
        0,
        "network_error",
        "Unable to reach Anvil Bench. Check your network connection and try again."
      );
    }

    if (guard && guard !== this.csrfBox.guard) {
      throw new ApiError(401, "session_changed", "Your session changed. Sign in again.");
    }
    const headerToken = response.headers.get(CSRF_HEADER_NAME);
    if (headerToken) {
      this.setCsrfToken(headerToken);
    }

    if (!response.ok) {
      let errorCode = `http_${response.status}`;
      let projectError: string | undefined;
      try {
        const parsed = (await response.json()) as {
          error?: unknown;
          message?: unknown;
        };
        if (typeof parsed.error === "string" && parsed.error.trim()) {
          errorCode = parsed.error.trim();
        }
        if (errorCode === "project_conflict" && typeof parsed.message === "string") {
          projectError = parsed.message;
        }
      } catch {
        // Ignore non-JSON error bodies and rely on plain-language status mapping.
      }

      if (guard === this.csrfBox.guard) {
        this.handleAccessDenial(response.status, errorCode, path === "/me/session");
      }
      const retryAfterRaw = response.headers.get("Retry-After");
      const retryAfterSeconds = retryAfterRaw
        ? Number.parseInt(retryAfterRaw, 10)
        : undefined;
      const validRetryAfter =
        retryAfterSeconds !== undefined && Number.isFinite(retryAfterSeconds)
          ? retryAfterSeconds
          : undefined;

      // Auto-recover once on token-related 403 CSRF errors (excluding csrf_origin_mismatch / fetch-site rejections).
      if (
        mutating &&
        response.status === 403 &&
        RECOVERABLE_CSRF_ERROR_CODES.has(errorCode.toLowerCase()) &&
        !options._csrfRetried
      ) {
        this.clearCsrfToken();
        try {
          const refreshed = await this.bootstrapSession(options.signal);
          if (refreshed.csrf_token || this.getCsrfToken()) {
            return await this.request<T>(upperMethod, path, {
              ...options,
              _csrfRetried: true,
            });
          }
        } catch (refreshErr) {
          if (
            options.signal?.aborted ||
            (refreshErr instanceof Error && refreshErr.name === "AbortError") ||
            (refreshErr instanceof ApiError && refreshErr.status === 401)
          ) {
            throw refreshErr;
          }
          // Fall through and surface the original 403 CSRF error.
        }
      }

      throw new ApiError(
        response.status,
        errorCode,
        projectError ?? mapPlainLanguageError(response.status, errorCode, validRetryAfter),
        validRetryAfter
      );
    }

    if (response.status === 204 || !expectBody) {
      return undefined as T;
    }

    const text = await response.text();
    if (!text.trim()) {
      throw new ApiError(
        response.status,
        "empty_response",
        "Anvil Bench returned an empty response. Refresh the page and try again."
      );
    }

    try {
      return JSON.parse(text) as T;
    } catch {
      throw new ApiError(
        response.status,
        "invalid_json",
        "Anvil Bench returned an unexpected response format. Refresh the page and try again."
      );
    }
  }
}

export function createBenchScopedApi(
  client: AnvilApiClient,
  benchId: string | null | undefined
): AnvilApiClient {
  return client.forBench(benchId);
}

export const api = new AnvilApiClient();
