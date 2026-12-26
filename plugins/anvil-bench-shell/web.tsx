export const PLUGIN_ID = "anvil.bench-shell";
export const ADAPTER_ID = "pi-roam";
export const RUNTIME_VERSION = "1.11.0";
export const DEFAULT_ALLOWED_ORIGIN = "https://bench.example.test";
export const DEFAULT_STYLESHEET_HREF = "/_pi-roam/plugins/anvil-bench-shell/theme.css";
export const THEME_STORAGE_KEY = "pi.chrome.remembered-theme";
export const THEME_LINK_ID = "anvil-bench-shell-theme-stylesheet";

export const ALLOWED_BRIDGE_TYPES = [
  "anvil:theme",
  "anvil:open-conversation",
  "anvil:focus-worktree",
  "runtime:ready",
  "runtime:active-context",
  "runtime:connection",
] as const;

export const INBOUND_BRIDGE_TYPES = [
  "anvil:theme",
  "anvil:open-conversation",
  "anvil:focus-worktree",
] as const;

export const OUTBOUND_BRIDGE_TYPES = [
  "runtime:ready",
  "runtime:active-context",
  "runtime:connection",
] as const;

export type RuntimeBridgeMessageType = (typeof ALLOWED_BRIDGE_TYPES)[number];
export type InboundBridgeMessageType = (typeof INBOUND_BRIDGE_TYPES)[number];
export type OutboundBridgeMessageType = (typeof OUTBOUND_BRIDGE_TYPES)[number];

export type AnvilTheme = "vellum" | "night";
export type RuntimeConnectionState = "connected" | "reconnecting" | "offline";

export interface RuntimeCapabilities {
  embedded_viewport: boolean;
  deep_link_conversation: boolean;
  native_swarm_board: boolean;
  guest_invites: boolean;
  theme_sync: boolean;
}

export interface AnvilThemePayload {
  theme: AnvilTheme;
}

export interface AnvilOpenConversationPayload {
  conversationKey: string;
}

export interface AnvilFocusWorktreePayload {
  path: string;
  branch: string;
}

export interface RuntimeReadyPayload {
  adapter: string;
  version: string;
  capabilities: RuntimeCapabilities;
}

export interface RuntimeActiveContextPayload {
  title: string;
  conversationKey: string;
}

export interface RuntimeConnectionPayload {
  state: RuntimeConnectionState;
}

export type RuntimeBridgeMessage =
  | { type: "anvil:theme"; payload: AnvilThemePayload }
  | { type: "anvil:open-conversation"; payload: AnvilOpenConversationPayload }
  | { type: "anvil:focus-worktree"; payload: AnvilFocusWorktreePayload }
  | { type: "runtime:ready"; payload: RuntimeReadyPayload }
  | { type: "runtime:active-context"; payload: RuntimeActiveContextPayload }
  | { type: "runtime:connection"; payload: RuntimeConnectionPayload };

export type InboundRuntimeBridgeMessage = Extract<
  RuntimeBridgeMessage,
  { type: InboundBridgeMessageType }
>;

export type OutboundRuntimeBridgeMessage = Extract<
  RuntimeBridgeMessage,
  { type: OutboundBridgeMessageType }
>;

export const DEFAULT_CAPABILITIES: Readonly<RuntimeCapabilities> = Object.freeze({
  embedded_viewport: true,
  deep_link_conversation: true,
  native_swarm_board: true,
  guest_invites: true,
  theme_sync: true,
});

const ALLOWED_BRIDGE_TYPE_SET: ReadonlySet<string> = new Set(ALLOWED_BRIDGE_TYPES);
const INBOUND_BRIDGE_TYPE_SET: ReadonlySet<string> = new Set(INBOUND_BRIDGE_TYPES);
const OUTBOUND_BRIDGE_TYPE_SET: ReadonlySet<string> = new Set(OUTBOUND_BRIDGE_TYPES);

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface ClassListLike {
  add(...tokens: string[]): void;
  remove(...tokens: string[]): void;
  contains?(token: string): boolean;
}

export interface ElementLike {
  tagName?: string;
  id: string;
  rel?: string;
  href?: string;
  setAttribute(name: string, value: string): void;
  getAttribute(name: string): string | null;
  classList?: ClassListLike;
}

export interface ContainerLike {
  appendChild(node: ElementLike): ElementLike;
}

export interface DocumentLike {
  head?: ContainerLike | null;
  documentElement?: ElementLike | null;
  getElementById(id: string): ElementLike | null;
  createElement(tagName: string): ElementLike;
}

export interface MessageEventLike {
  origin: string;
  source?: unknown;
  data: unknown;
}

export interface PostMessageTargetLike {
  postMessage(message: unknown, targetOrigin: string): void;
}

export interface WindowLike {
  self?: unknown;
  top?: unknown;
  parent?: PostMessageTargetLike | null;
  document?: DocumentLike | null;
  localStorage?: StorageLike | null;
  addEventListener(type: string, listener: (event: MessageEventLike) => void): void;
  removeEventListener(type: string, listener: (event: MessageEventLike) => void): void;
}

export interface TitleBarViewProps {
  home?: unknown;
  account?: unknown;
  [key: string]: unknown;
}

export type TitleBarComponent<TResult = unknown> = (props: TitleBarViewProps) => TResult;

export interface HostKeepsSignInRegistry {
  register?: (fn: () => boolean) => void;
  set?: (id: string, fn: () => boolean) => void;
}

export interface ComponentTokenRegistry {
  wrap?: (name: string, wrapper: (BuiltIn: TitleBarComponent) => TitleBarComponent) => void;
  register?: (name: string, wrapper: (BuiltIn: TitleBarComponent) => TitleBarComponent) => void;
  set?: (name: string, wrapper: (BuiltIn: TitleBarComponent) => TitleBarComponent) => void;
}

export interface PiRoamWebHostContext {
  HostKeepsSignIn?: HostKeepsSignInRegistry;
  hostKeepsSignIn?: HostKeepsSignInRegistry;
  registerHostKeepsSignIn?: (fn: () => boolean) => void;
  TitleBarView?: {
    wrap?: (wrapper: (BuiltIn: TitleBarComponent) => TitleBarComponent) => void;
    override?: (wrapper: (BuiltIn: TitleBarComponent) => TitleBarComponent) => void;
  };
  components?: ComponentTokenRegistry;
  registerComponent?: (
    name: string,
    wrapper: (BuiltIn: TitleBarComponent) => TitleBarComponent,
  ) => void;
  useOpenConversation?: () => (conversationKey: string) => void;
  openConversation?: (conversationKey: string) => void;
  focusWorktree?: (payload: AnvilFocusWorktreePayload) => void;
}

export interface RuntimeBridgeHandlers {
  onTheme?: (payload: AnvilThemePayload) => void;
  onOpenConversation?: (payload: AnvilOpenConversationPayload) => void;
  onFocusWorktree?: (payload: AnvilFocusWorktreePayload) => void;
}

export interface RuntimeBridgeOptions {
  window: WindowLike;
  parentWindow?: PostMessageTargetLike | null;
  allowedOrigin?: string;
  handlers?: RuntimeBridgeHandlers;
}

export interface RuntimeBridge {
  readonly allowedOrigin: string;
  start(): void;
  stop(): void;
  handleMessage(event: MessageEventLike): boolean;
  postMessage(message: OutboundRuntimeBridgeMessage): boolean;
  sendReady(payload?: Partial<RuntimeReadyPayload>): boolean;
  sendActiveContext(payload: RuntimeActiveContextPayload): boolean;
  sendConnection(state: RuntimeConnectionState): boolean;
}

export interface BenchShellPluginOptions {
  allowedOrigin?: string;
  stylesheetHref?: string;
  window?: WindowLike | null;
  document?: DocumentLike | null;
  storage?: StorageLike | null;
  capabilities?: Partial<RuntimeCapabilities>;
  onTheme?: (payload: AnvilThemePayload) => void;
  onOpenConversation?: (payload: AnvilOpenConversationPayload) => void;
  onFocusWorktree?: (payload: AnvilFocusWorktreePayload) => void;
}

export interface BenchShellPlugin {
  readonly id: string;
  readonly adapter: string;
  readonly version: string;
  readonly allowedOrigin: string;
  readonly stylesheetHref: string;
  readonly capabilities: Readonly<RuntimeCapabilities>;
  isEmbedded(): boolean;
  hostKeepsSignIn(): boolean;
  wrapTitleBarView<TResult = unknown>(
    BuiltIn: TitleBarComponent<TResult>,
  ): TitleBarComponent<TResult>;
  applyTheme(theme: AnvilTheme): boolean;
  ensureStylesheet(): ElementLike | null;
  register(host: PiRoamWebHostContext): {
    hostKeepsSignIn: () => boolean;
    wrapTitleBarView: (BuiltIn: TitleBarComponent) => TitleBarComponent;
    dispose: () => void;
  };
  mount(host?: PiRoamWebHostContext): () => void;
  readonly bridge: RuntimeBridge | null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Validates and canonicalizes an explicit HTTPS parent origin.
 * Rejects wildcards (*), opaque "null", non-HTTPS schemes, userinfo,
 * paths, query strings, fragments, and whitespace.
 */
export function validateAllowedOrigin(origin: string): string {
  if (typeof origin !== "string" || origin.length === 0) {
    throw new Error("anvil.bench-shell: allowedOrigin must be a non-empty HTTPS origin");
  }
  if (/\s/.test(origin)) {
    throw new Error("anvil.bench-shell: allowedOrigin must not contain whitespace");
  }
  if (origin === "null" || origin.includes("*")) {
    throw new Error("anvil.bench-shell: wildcard and opaque origins are forbidden");
  }

  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new Error(`anvil.bench-shell: invalid allowedOrigin "${origin}"`);
  }

  if (parsed.protocol !== "https:") {
    throw new Error("anvil.bench-shell: allowedOrigin must use https://");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("anvil.bench-shell: allowedOrigin must not include userinfo");
  }
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") {
    throw new Error("anvil.bench-shell: allowedOrigin must not include path, query, or fragment");
  }
  if (parsed.hostname.length === 0) {
    throw new Error("anvil.bench-shell: allowedOrigin must have a concrete hostname");
  }
  if (origin !== parsed.origin) {
    throw new Error("anvil.bench-shell: allowedOrigin must be a canonical origin without trailing slash");
  }

  return parsed.origin;
}

const SELF_ORIGIN_SENTINEL = "https://self.invalid";

/**
 * Validates that the theme stylesheet href is strictly self-hosted ('self'),
 * preventing external CDN URLs, backslash authority confusion, percent-encoded
 * traversal, data: URLs, or protocol-relative links.
 */
export function validateStylesheetHref(href: string): string {
  if (
    typeof href !== "string" ||
    href.length === 0 ||
    /\s/.test(href) ||
    /[\x00-\x1f\x7f]/.test(href)
  ) {
    throw new Error("anvil.bench-shell: stylesheetHref must be a non-empty relative path");
  }
  if (href.includes("\\")) {
    throw new Error("anvil.bench-shell: stylesheetHref must not contain backslashes");
  }
  const lower = href.toLowerCase();
  if (
    lower.startsWith("http:") ||
    lower.startsWith("https:") ||
    lower.startsWith("//") ||
    lower.startsWith("data:") ||
    lower.startsWith("javascript:") ||
    lower.startsWith("blob:")
  ) {
    throw new Error("anvil.bench-shell: external or non-self stylesheet URLs are forbidden");
  }
  if (!href.startsWith("/") && !href.startsWith("./")) {
    throw new Error("anvil.bench-shell: stylesheetHref must start with '/' or './'");
  }
  if (/%2e|%2f|%5c/i.test(href)) {
    throw new Error("anvil.bench-shell: encoded traversal or separator sequences are forbidden");
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(href);
  } catch {
    throw new Error("anvil.bench-shell: stylesheetHref contains invalid percent-encoding");
  }
  if (decoded.includes("\\") || decoded.includes("..") || /[\x00-\x1f\x7f]/.test(decoded)) {
    throw new Error("anvil.bench-shell: stylesheetHref must not traverse directories");
  }

  let resolved: URL;
  try {
    resolved = new URL(href, SELF_ORIGIN_SENTINEL);
  } catch {
    throw new Error("anvil.bench-shell: stylesheetHref is not a valid relative URL");
  }
  if (
    resolved.origin !== SELF_ORIGIN_SENTINEL ||
    resolved.search !== "" ||
    resolved.hash !== "" ||
    !resolved.pathname.toLowerCase().endsWith(".css")
  ) {
    throw new Error("anvil.bench-shell: stylesheetHref must resolve to a self-hosted .css path");
  }

  return href;
}

const CAPABILITY_KEYS: readonly (keyof RuntimeCapabilities)[] = [
  "embedded_viewport",
  "deep_link_conversation",
  "native_swarm_board",
  "guest_invites",
  "theme_sync",
];

/**
 * Merges optional partial capability overrides onto a base RuntimeCapabilities
 * object without allowing `undefined` to clobber defaults, and rejecting any
 * defined non-boolean override value.
 */
export function mergeCapabilities(
  base: Readonly<RuntimeCapabilities>,
  overrides?: Partial<RuntimeCapabilities>,
): RuntimeCapabilities {
  const merged: RuntimeCapabilities = {
    embedded_viewport: base.embedded_viewport,
    deep_link_conversation: base.deep_link_conversation,
    native_swarm_board: base.native_swarm_board,
    guest_invites: base.guest_invites,
    theme_sync: base.theme_sync,
  };
  if (!overrides) {
    return merged;
  }
  for (const key of CAPABILITY_KEYS) {
    if (!Object.hasOwn(overrides, key)) {
      continue;
    }
    const value = overrides[key];
    if (value === undefined) {
      continue;
    }
    if (typeof value !== "boolean") {
      throw new TypeError(`anvil.bench-shell: capability "${key}" must be a boolean`);
    }
    merged[key] = value;
  }
  return merged;
}

function isValidCapabilities(value: unknown): value is RuntimeCapabilities {
  if (!isPlainObject(value)) {
    return false;
  }
  const keys = Object.keys(value);
  if (keys.length !== 5) {
    return false;
  }
  return (
    typeof value.embedded_viewport === "boolean" &&
    typeof value.deep_link_conversation === "boolean" &&
    typeof value.native_swarm_board === "boolean" &&
    typeof value.guest_invites === "boolean" &&
    typeof value.theme_sync === "boolean"
  );
}

/**
 * Strictly validates an unknown value against contracts/control-api.v1.json
 * $defs.RuntimeBridgeMessage and per-message payload schemas.
 */
export function parseRuntimeBridgeMessage(data: unknown): RuntimeBridgeMessage | null {
  if (!isPlainObject(data)) {
    return null;
  }

  // additionalProperties: false on RuntimeBridgeMessage
  const topKeys = Object.keys(data);
  if (topKeys.length !== 2 || !Object.hasOwn(data, "type") || !Object.hasOwn(data, "payload")) {
    return null;
  }

  const { type, payload } = data;
  if (typeof type !== "string" || !ALLOWED_BRIDGE_TYPE_SET.has(type)) {
    return null;
  }
  if (!isPlainObject(payload)) {
    return null;
  }

  switch (type as RuntimeBridgeMessageType) {
    case "anvil:theme": {
      if (payload.theme !== "vellum" && payload.theme !== "night") {
        return null;
      }
      return { type: "anvil:theme", payload: { theme: payload.theme } };
    }
    case "anvil:open-conversation": {
      if (
        typeof payload.conversationKey !== "string" ||
        payload.conversationKey.trim().length === 0 ||
        payload.conversationKey.length > 256
      ) {
        return null;
      }
      return {
        type: "anvil:open-conversation",
        payload: { conversationKey: payload.conversationKey },
      };
    }
    case "anvil:focus-worktree": {
      if (
        typeof payload.path !== "string" ||
        payload.path.trim().length === 0 ||
        payload.path.length > 512 ||
        payload.path.startsWith("/") ||
        payload.path.includes("..") ||
        payload.path.includes("\\") ||
        payload.path.includes("\0")
      ) {
        return null;
      }
      if (
        typeof payload.branch !== "string" ||
        payload.branch.trim().length === 0 ||
        payload.branch.length > 256
      ) {
        return null;
      }
      return {
        type: "anvil:focus-worktree",
        payload: { path: payload.path, branch: payload.branch },
      };
    }
    case "runtime:ready": {
      if (
        typeof payload.adapter !== "string" ||
        payload.adapter.length === 0 ||
        payload.adapter.length > 64 ||
        typeof payload.version !== "string" ||
        payload.version.length === 0 ||
        payload.version.length > 64 ||
        !isValidCapabilities(payload.capabilities)
      ) {
        return null;
      }
      return {
        type: "runtime:ready",
        payload: {
          adapter: payload.adapter,
          version: payload.version,
          capabilities: { ...payload.capabilities },
        },
      };
    }
    case "runtime:active-context": {
      if (
        typeof payload.title !== "string" ||
        payload.title.length > 512 ||
        typeof payload.conversationKey !== "string" ||
        payload.conversationKey.length > 256
      ) {
        return null;
      }
      return {
        type: "runtime:active-context",
        payload: {
          title: payload.title,
          conversationKey: payload.conversationKey,
        },
      };
    }
    case "runtime:connection": {
      if (
        payload.state !== "connected" &&
        payload.state !== "reconnecting" &&
        payload.state !== "offline"
      ) {
        return null;
      }
      return {
        type: "runtime:connection",
        payload: { state: payload.state },
      };
    }
  }
}

/**
 * Determines whether the runtime is executing inside an embedded iframe.
 * Cross-origin access to window.top throws SecurityError, which also proves embedding.
 */
export function isWindowEmbedded(win?: WindowLike | null): boolean {
  if (!win) {
    return false;
  }
  try {
    const selfRef = win.self ?? win;
    const topRef = win.top;
    if (topRef === undefined || topRef === null) {
      return false;
    }
    return selfRef !== topRef;
  } catch {
    return true;
  }
}

/**
 * Ensures the 'self'-hosted theme.css stylesheet is attached via <link rel="stylesheet">.
 * Never injects an inline <style> element (strict style-src 'self' CSP compliance).
 */
export function ensureThemeStylesheet(
  doc: DocumentLike | null | undefined,
  href: string = DEFAULT_STYLESHEET_HREF,
): ElementLike | null {
  const safeHref = validateStylesheetHref(href);
  if (!doc || !doc.head) {
    return null;
  }

  const existing = doc.getElementById(THEME_LINK_ID);
  if (existing) {
    if (existing.getAttribute("href") !== safeHref) {
      existing.setAttribute("href", safeHref);
    }
    if (existing.getAttribute("rel") !== "stylesheet") {
      existing.setAttribute("rel", "stylesheet");
    }
    return existing;
  }

  const link = doc.createElement("link");
  link.id = THEME_LINK_ID;
  link.setAttribute("id", THEME_LINK_ID);
  link.setAttribute("rel", "stylesheet");
  link.setAttribute("href", safeHref);
  doc.head.appendChild(link);
  return link;
}

/**
 * Applies Vellum Drafting ("vellum") or Blueprint Night ("night") via documentElement
 * attributes and class toggling, and remembers the choice under pi.chrome.remembered-theme.
 */
export function applyAnvilTheme(
  theme: AnvilTheme,
  doc?: DocumentLike | null,
  storage?: StorageLike | null,
): boolean {
  if (theme !== "vellum" && theme !== "night") {
    return false;
  }

  const root = doc?.documentElement;
  if (root) {
    root.setAttribute("data-anvil-theme", theme);
    root.setAttribute("data-theme", theme === "night" ? "dark" : "light");
    if (root.classList) {
      root.classList.remove("anvil-theme-vellum", "anvil-theme-night");
      root.classList.add(theme === "night" ? "anvil-theme-night" : "anvil-theme-vellum");
    }
  }

  if (storage) {
    try {
      storage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage quota or sandbox restrictions.
    }
  }

  return true;
}

export function readRememberedTheme(storage?: StorageLike | null): AnvilTheme {
  if (!storage) {
    return "vellum";
  }
  try {
    const raw = storage.getItem(THEME_STORAGE_KEY);
    return raw === "night" ? "night" : "vellum";
  } catch {
    return "vellum";
  }
}

/**
 * Wraps Pi Roam 1.11.0's built-in TitleBarView component to suppress duplicate
 * home and account controls when embedded inside Anvil Bench.
 */
export function createTitleBarViewWrapper<TResult = unknown>(
  BuiltIn: TitleBarComponent<TResult>,
  isEmbeddedFn: () => boolean,
): TitleBarComponent<TResult> {
  return function AnvilBenchTitleBarView(props: TitleBarViewProps): TResult {
    if (!isEmbeddedFn()) {
      return BuiltIn(props);
    }
    return BuiltIn({
      ...props,
      home: null,
      account: null,
    });
  };
}

/**
 * Origin-pinned 6-message window.postMessage bridge matching RuntimeBridgeMessage.
 * Silently drops any inbound frame with mismatched origin, mismatched source,
 * unknown type, or invalid payload. Always passes exact allowedOrigin on outbound calls.
 */
export function createRuntimeBridge(options: RuntimeBridgeOptions): RuntimeBridge {
  const allowedOrigin = validateAllowedOrigin(
    options.allowedOrigin ?? DEFAULT_ALLOWED_ORIGIN,
  );
  const win = options.window;
  const parentWindow = options.parentWindow !== undefined ? options.parentWindow : win.parent ?? null;
  const handlers = options.handlers ?? {};

  let listening = false;

  function handleMessage(event: MessageEventLike): boolean {
    if (!event || typeof event.origin !== "string") {
      return false;
    }
    // Strict origin pinning: silently drop any foreign, wildcard, or opaque origin.
    if (event.origin !== allowedOrigin) {
      return false;
    }
    // Reject frames not originating from the expected parent window when known.
    if (parentWindow !== null && event.source !== parentWindow) {
      return false;
    }

    const parsed = parseRuntimeBridgeMessage(event.data);
    if (!parsed || !INBOUND_BRIDGE_TYPE_SET.has(parsed.type)) {
      return false;
    }

    switch (parsed.type) {
      case "anvil:theme":
        handlers.onTheme?.(parsed.payload);
        return true;
      case "anvil:open-conversation":
        handlers.onOpenConversation?.(parsed.payload);
        return true;
      case "anvil:focus-worktree":
        handlers.onFocusWorktree?.(parsed.payload);
        return true;
      default:
        return false;
    }
  }

  function postMessage(message: OutboundRuntimeBridgeMessage): boolean {
    if (!parentWindow || parentWindow === (win as unknown)) {
      return false;
    }
    const validated = parseRuntimeBridgeMessage(message);
    if (!validated || !OUTBOUND_BRIDGE_TYPE_SET.has(validated.type)) {
      return false;
    }
    parentWindow.postMessage(validated, allowedOrigin);
    return true;
  }

  function sendReady(payload: Partial<RuntimeReadyPayload> = {}): boolean {
    return postMessage({
      type: "runtime:ready",
      payload: {
        adapter: payload.adapter ?? ADAPTER_ID,
        version: payload.version ?? RUNTIME_VERSION,
        capabilities: mergeCapabilities(DEFAULT_CAPABILITIES, payload.capabilities),
      },
    });
  }

  function sendActiveContext(payload: RuntimeActiveContextPayload): boolean {
    return postMessage({
      type: "runtime:active-context",
      payload,
    });
  }

  function sendConnection(state: RuntimeConnectionState): boolean {
    return postMessage({
      type: "runtime:connection",
      payload: { state },
    });
  }

  function start(): void {
    if (listening) {
      return;
    }
    win.addEventListener("message", handleMessage);
    listening = true;
  }

  function stop(): void {
    if (!listening) {
      return;
    }
    win.removeEventListener("message", handleMessage);
    listening = false;
  }

  return {
    allowedOrigin,
    start,
    stop,
    handleMessage,
    postMessage,
    sendReady,
    sendActiveContext,
    sendConnection,
  };
}

function getDefaultWindow(): WindowLike | null {
  const g = globalThis as { window?: WindowLike };
  return g.window ?? null;
}

/**
 * Zero-fork Pi Roam 1.11.0 plugin factory (`anvil.bench-shell`).
 * - Enables HostKeepsSignIn when embedded to suppress duplicate sign-out chrome.
 * - Wraps TitleBarView with `home: null` and `account: null` when embedded.
 * - Links 'self'-hosted theme.css (zero inline <style>, zero external CDNs).
 * - Starts the origin-pinned 6-message postMessage bridge.
 */
export function createBenchShellPlugin(
  options: BenchShellPluginOptions = {},
): BenchShellPlugin {
  const allowedOrigin = validateAllowedOrigin(
    options.allowedOrigin ?? DEFAULT_ALLOWED_ORIGIN,
  );
  const stylesheetHref = validateStylesheetHref(
    options.stylesheetHref ?? DEFAULT_STYLESHEET_HREF,
  );
  const win = options.window !== undefined ? options.window : getDefaultWindow();
  const doc = options.document !== undefined ? options.document : win?.document ?? null;
  const storage = options.storage !== undefined ? options.storage : win?.localStorage ?? null;
  const capabilities: Readonly<RuntimeCapabilities> = Object.freeze(
    mergeCapabilities(DEFAULT_CAPABILITIES, options.capabilities),
  );

  let activeHost: PiRoamWebHostContext | undefined;

  const isEmbedded = (): boolean => isWindowEmbedded(win);
  const hostKeepsSignIn = (): boolean => isEmbedded();

  const applyTheme = (theme: AnvilTheme): boolean => applyAnvilTheme(theme, doc, storage);
  const ensureStylesheet = (): ElementLike | null => ensureThemeStylesheet(doc, stylesheetHref);

  const bridge: RuntimeBridge | null = win
    ? createRuntimeBridge({
        window: win,
        allowedOrigin,
        handlers: {
          onTheme(payload) {
            applyTheme(payload.theme);
            options.onTheme?.(payload);
          },
          onOpenConversation(payload) {
            const opener =
              activeHost?.useOpenConversation?.() ?? activeHost?.openConversation;
            opener?.(payload.conversationKey);
            options.onOpenConversation?.(payload);
          },
          onFocusWorktree(payload) {
            activeHost?.focusWorktree?.(payload);
            options.onFocusWorktree?.(payload);
          },
        },
      })
    : null;

  function wrapTitleBarView<TResult = unknown>(
    BuiltIn: TitleBarComponent<TResult>,
  ): TitleBarComponent<TResult> {
    return createTitleBarViewWrapper(BuiltIn, isEmbedded);
  }

  function mount(host?: PiRoamWebHostContext): () => void {
    if (host) {
      activeHost = host;
    }
    ensureStylesheet();
    applyTheme(readRememberedTheme(storage));
    if (bridge) {
      bridge.start();
      if (isEmbedded()) {
        bridge.sendReady({
          adapter: ADAPTER_ID,
          version: RUNTIME_VERSION,
          capabilities: { ...capabilities },
        });
      }
    }
    return () => {
      bridge?.stop();
    };
  }

  function register(host: PiRoamWebHostContext) {
    activeHost = host;

    if (typeof host.registerHostKeepsSignIn === "function") {
      host.registerHostKeepsSignIn(hostKeepsSignIn);
    } else {
      const signInRegistry = host.HostKeepsSignIn ?? host.hostKeepsSignIn;
      if (signInRegistry?.register) {
        signInRegistry.register(hostKeepsSignIn);
      } else if (signInRegistry?.set) {
        signInRegistry.set(PLUGIN_ID, hostKeepsSignIn);
      }
    }

    const titleBarWrapper = (BuiltIn: TitleBarComponent): TitleBarComponent =>
      wrapTitleBarView(BuiltIn);

    if (host.TitleBarView?.wrap) {
      host.TitleBarView.wrap(titleBarWrapper);
    } else if (host.TitleBarView?.override) {
      host.TitleBarView.override(titleBarWrapper);
    } else if (typeof host.registerComponent === "function") {
      host.registerComponent("TitleBarView", titleBarWrapper);
    } else if (host.components?.wrap) {
      host.components.wrap("TitleBarView", titleBarWrapper);
    } else if (host.components?.register) {
      host.components.register("TitleBarView", titleBarWrapper);
    } else if (host.components?.set) {
      host.components.set("TitleBarView", titleBarWrapper);
    }

    const dispose = mount(host);
    return {
      hostKeepsSignIn,
      wrapTitleBarView: titleBarWrapper,
      dispose,
    };
  }

  return {
    id: PLUGIN_ID,
    adapter: ADAPTER_ID,
    version: RUNTIME_VERSION,
    allowedOrigin,
    stylesheetHref,
    capabilities,
    isEmbedded,
    hostKeepsSignIn,
    wrapTitleBarView,
    applyTheme,
    ensureStylesheet,
    register,
    mount,
    bridge,
  };
}

export function register(
  host: PiRoamWebHostContext,
  options: BenchShellPluginOptions = {},
): BenchShellPlugin {
  const plugin = createBenchShellPlugin(options);
  plugin.register(host);
  return plugin;
}

export default createBenchShellPlugin;
