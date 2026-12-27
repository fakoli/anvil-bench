// web.tsx
var PLUGIN_ID = "anvil.bench-shell";
var ADAPTER_ID = "pi-roam";
var RUNTIME_VERSION = "1.11.0";
var DEFAULT_ALLOWED_ORIGIN = "https://bench.example.test";
var DEFAULT_STYLESHEET_HREF = "/_pi-roam/plugins/anvil-bench-shell/theme.css";
var THEME_STORAGE_KEY = "pi.chrome.remembered-theme";
var THEME_LINK_ID = "anvil-bench-shell-theme-stylesheet";
var SANDBOX_DATA_ROOT = "/sandbox/data";
var ALLOWED_BRIDGE_TYPES = [
  "anvil:theme",
  "anvil:open-conversation",
  "anvil:focus-worktree",
  "runtime:ready",
  "runtime:active-context",
  "runtime:connection"
];
var INBOUND_BRIDGE_TYPES = [
  "anvil:theme",
  "anvil:open-conversation",
  "anvil:focus-worktree"
];
var OUTBOUND_BRIDGE_TYPES = [
  "runtime:ready",
  "runtime:active-context",
  "runtime:connection"
];
var DEFAULT_CAPABILITIES = Object.freeze({
  embedded_viewport: true,
  deep_link_conversation: true,
  native_swarm_board: true,
  guest_invites: true,
  theme_sync: true
});
var ALLOWED_BRIDGE_TYPE_SET = new Set(ALLOWED_BRIDGE_TYPES);
var INBOUND_BRIDGE_TYPE_SET = new Set(INBOUND_BRIDGE_TYPES);
var OUTBOUND_BRIDGE_TYPE_SET = new Set(OUTBOUND_BRIDGE_TYPES);
function isPlainObject(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}
function isLoopbackHostname(hostname) {
  return hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1";
}
function validateAllowedOrigin(origin) {
  if (typeof origin !== "string" || origin.length === 0) {
    throw new Error("anvil.bench-shell: allowedOrigin must be a non-empty origin");
  }
  if (/\s/.test(origin)) {
    throw new Error("anvil.bench-shell: allowedOrigin must not contain whitespace");
  }
  if (origin === "null" || origin.includes("*")) {
    throw new Error("anvil.bench-shell: wildcard and opaque origins are forbidden");
  }
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    throw new Error(`anvil.bench-shell: invalid allowedOrigin "${origin}"`);
  }
  if (parsed.protocol === "https:") {
  } else if (parsed.protocol === "http:") {
    if (!isLoopbackHostname(parsed.hostname)) {
      throw new Error(
        "anvil.bench-shell: non-loopback http:// allowedOrigin is forbidden"
      );
    }
  } else {
    throw new Error("anvil.bench-shell: allowedOrigin must use https:// or loopback http://");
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
function resolveAllowedOrigin(options) {
  if (options?.allowedOrigin !== void 0) {
    return validateAllowedOrigin(options.allowedOrigin);
  }
  if (options?.host?.allowedOrigin !== void 0) {
    return validateAllowedOrigin(options.host.allowedOrigin);
  }
  if (options?.host?.config?.allowedOrigin !== void 0) {
    return validateAllowedOrigin(options.host.config.allowedOrigin);
  }
  if (options?.window && options.window.location !== void 0 && options.window.location !== null) {
    return validateAllowedOrigin(options.window.location.origin ?? "");
  }
  return DEFAULT_ALLOWED_ORIGIN;
}
var SELF_ORIGIN_SENTINEL = "https://self.invalid";
function validateStylesheetHref(href) {
  if (typeof href !== "string" || href.length === 0 || /\s/.test(href) || /[\x00-\x1f\x7f]/.test(href)) {
    throw new Error("anvil.bench-shell: stylesheetHref must be a non-empty relative path");
  }
  if (href.includes("\\")) {
    throw new Error("anvil.bench-shell: stylesheetHref must not contain backslashes");
  }
  const lower = href.toLowerCase();
  if (lower.startsWith("http:") || lower.startsWith("https:") || lower.startsWith("//") || lower.startsWith("data:") || lower.startsWith("javascript:") || lower.startsWith("blob:")) {
    throw new Error("anvil.bench-shell: external or non-self stylesheet URLs are forbidden");
  }
  if (!href.startsWith("/") && !href.startsWith("./")) {
    throw new Error("anvil.bench-shell: stylesheetHref must start with '/' or './'");
  }
  if (/%2e|%2f|%5c/i.test(href)) {
    throw new Error("anvil.bench-shell: encoded traversal or separator sequences are forbidden");
  }
  let decoded;
  try {
    decoded = decodeURIComponent(href);
  } catch {
    throw new Error("anvil.bench-shell: stylesheetHref contains invalid percent-encoding");
  }
  if (decoded.includes("\\") || decoded.includes("..") || /[\x00-\x1f\x7f]/.test(decoded)) {
    throw new Error("anvil.bench-shell: stylesheetHref must not traverse directories");
  }
  let resolved;
  try {
    resolved = new URL(href, SELF_ORIGIN_SENTINEL);
  } catch {
    throw new Error("anvil.bench-shell: stylesheetHref is not a valid relative URL");
  }
  if (resolved.origin !== SELF_ORIGIN_SENTINEL || resolved.search !== "" || resolved.hash !== "" || !resolved.pathname.toLowerCase().endsWith(".css")) {
    throw new Error("anvil.bench-shell: stylesheetHref must resolve to a self-hosted .css path");
  }
  return href;
}
function normalizeWorktreePath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0 || rawPath !== rawPath.trim() || rawPath.length > 512 || rawPath.includes("\\") || /[\x00-\x1f\x7f]/.test(rawPath)) {
    return null;
  }
  if (rawPath.startsWith("//")) {
    return null;
  }
  const isAbsolutePath = rawPath.startsWith("/");
  const rawSegments = rawPath.split("/");
  for (const seg of rawSegments) {
    if (seg === "..") {
      return null;
    }
  }
  const normalizedSegments = [];
  for (const seg of rawSegments) {
    if (seg === "" || seg === ".") {
      continue;
    }
    normalizedSegments.push(seg);
  }
  if (normalizedSegments.length === 0) {
    return null;
  }
  const normalized = (isAbsolutePath ? "/" : "") + normalizedSegments.join("/");
  if (isAbsolutePath) {
    if (normalized !== SANDBOX_DATA_ROOT && !normalized.startsWith(`${SANDBOX_DATA_ROOT}/`)) {
      return null;
    }
  }
  return normalized;
}
var CAPABILITY_KEYS = [
  "embedded_viewport",
  "deep_link_conversation",
  "native_swarm_board",
  "guest_invites",
  "theme_sync"
];
function mergeCapabilities(base, overrides) {
  const merged = {
    embedded_viewport: base.embedded_viewport,
    deep_link_conversation: base.deep_link_conversation,
    native_swarm_board: base.native_swarm_board,
    guest_invites: base.guest_invites,
    theme_sync: base.theme_sync
  };
  if (!overrides) {
    return merged;
  }
  for (const key of CAPABILITY_KEYS) {
    if (!Object.hasOwn(overrides, key)) {
      continue;
    }
    const value = overrides[key];
    if (value === void 0) {
      continue;
    }
    if (typeof value !== "boolean") {
      throw new TypeError(`anvil.bench-shell: capability "${key}" must be a boolean`);
    }
    merged[key] = value;
  }
  return merged;
}
function isValidCapabilities(value) {
  if (!isPlainObject(value)) {
    return false;
  }
  const keys = Object.keys(value);
  if (keys.length !== 5) {
    return false;
  }
  return typeof value.embedded_viewport === "boolean" && typeof value.deep_link_conversation === "boolean" && typeof value.native_swarm_board === "boolean" && typeof value.guest_invites === "boolean" && typeof value.theme_sync === "boolean";
}
function parseRuntimeBridgeMessage(data) {
  if (!isPlainObject(data)) {
    return null;
  }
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
  switch (type) {
    case "anvil:theme": {
      if (Object.keys(payload).length !== 1) {
        return null;
      }
      if (payload.theme !== "vellum" && payload.theme !== "night") {
        return null;
      }
      return { type: "anvil:theme", payload: { theme: payload.theme } };
    }
    case "anvil:open-conversation": {
      if (Object.keys(payload).length !== 1) {
        return null;
      }
      if (typeof payload.conversationKey !== "string" || payload.conversationKey.trim().length === 0 || payload.conversationKey.length > 256 || /[\x00-\x1f\x7f]/.test(payload.conversationKey)) {
        return null;
      }
      return {
        type: "anvil:open-conversation",
        payload: { conversationKey: payload.conversationKey }
      };
    }
    case "anvil:focus-worktree": {
      for (const key of Object.keys(payload)) {
        if (key !== "path" && key !== "branch") {
          return null;
        }
      }
      if (typeof payload.path !== "string") {
        return null;
      }
      const normalizedPath = normalizeWorktreePath(payload.path);
      if (normalizedPath === null) {
        return null;
      }
      if (payload.branch !== void 0) {
        if (typeof payload.branch !== "string" || payload.branch.length > 256 || /[\x00-\x1f\x7f]/.test(payload.branch)) {
          return null;
        }
        return {
          type: "anvil:focus-worktree",
          payload: { path: normalizedPath, branch: payload.branch }
        };
      }
      return {
        type: "anvil:focus-worktree",
        payload: { path: normalizedPath }
      };
    }
    case "runtime:ready": {
      if (Object.keys(payload).length !== 3) {
        return null;
      }
      if (typeof payload.adapter !== "string" || payload.adapter.length === 0 || payload.adapter.length > 64 || typeof payload.version !== "string" || payload.version.length === 0 || payload.version.length > 64 || !isValidCapabilities(payload.capabilities)) {
        return null;
      }
      return {
        type: "runtime:ready",
        payload: {
          adapter: payload.adapter,
          version: payload.version,
          capabilities: { ...payload.capabilities }
        }
      };
    }
    case "runtime:active-context": {
      if (Object.keys(payload).length !== 2) {
        return null;
      }
      if (typeof payload.title !== "string" || payload.title.length > 512 || typeof payload.conversationKey !== "string" || payload.conversationKey.length > 256) {
        return null;
      }
      return {
        type: "runtime:active-context",
        payload: {
          title: payload.title,
          conversationKey: payload.conversationKey
        }
      };
    }
    case "runtime:connection": {
      if (Object.keys(payload).length !== 1) {
        return null;
      }
      if (payload.state !== "connected" && payload.state !== "reconnecting" && payload.state !== "offline") {
        return null;
      }
      return {
        type: "runtime:connection",
        payload: { state: payload.state }
      };
    }
  }
}
function isWindowEmbedded(win) {
  if (!win) {
    return false;
  }
  try {
    const selfRef = win.self ?? win;
    const topRef = win.top;
    if (topRef === void 0 || topRef === null) {
      return false;
    }
    return selfRef !== topRef;
  } catch {
    return true;
  }
}
function ensureThemeStylesheet(doc, href = DEFAULT_STYLESHEET_HREF) {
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
function applyAnvilTheme(theme, doc, storage) {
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
    }
  }
  return true;
}
function readRememberedTheme(storage) {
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
function createTitleBarViewWrapper(BuiltIn, isEmbeddedFn, options) {
  const useOpenConversationHook = options?.useOpenConversation;
  const onOpenConversationReady = options?.onOpenConversationReady;
  if (typeof useOpenConversationHook === "function") {
    return function AnvilBenchTitleBarView(props) {
      const opener = useOpenConversationHook();
      if (typeof opener === "function") {
        onOpenConversationReady?.(opener);
      }
      if (!isEmbeddedFn()) {
        return BuiltIn(props);
      }
      return BuiltIn({
        ...props,
        home: null,
        account: null
      });
    };
  }
  return function AnvilBenchTitleBarView(props) {
    if (!isEmbeddedFn()) {
      return BuiltIn(props);
    }
    return BuiltIn({
      ...props,
      home: null,
      account: null
    });
  };
}
function createRuntimeBridge(options) {
  const allowedOrigin = resolveAllowedOrigin({
    allowedOrigin: options.allowedOrigin,
    host: options.host,
    window: options.window
  });
  const win = options.window;
  const parentWindow = options.parentWindow !== void 0 ? options.parentWindow : win.parent ?? null;
  const handlers = options.handlers ?? {};
  let listening = false;
  function handleMessage(event) {
    if (!event || typeof event.origin !== "string") {
      return false;
    }
    if (event.origin !== allowedOrigin) {
      return false;
    }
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
  function postMessage(message) {
    if (!parentWindow || parentWindow === win) {
      return false;
    }
    const validated = parseRuntimeBridgeMessage(message);
    if (!validated || !OUTBOUND_BRIDGE_TYPE_SET.has(validated.type)) {
      return false;
    }
    parentWindow.postMessage(validated, allowedOrigin);
    return true;
  }
  function sendReady(payload = {}) {
    return postMessage({
      type: "runtime:ready",
      payload: {
        adapter: payload.adapter ?? ADAPTER_ID,
        version: payload.version ?? RUNTIME_VERSION,
        capabilities: mergeCapabilities(DEFAULT_CAPABILITIES, payload.capabilities)
      }
    });
  }
  function sendActiveContext2(payload) {
    return postMessage({
      type: "runtime:active-context",
      payload
    });
  }
  function sendConnection2(state) {
    return postMessage({
      type: "runtime:connection",
      payload: { state }
    });
  }
  function start() {
    if (listening) {
      return;
    }
    win.addEventListener("message", handleMessage);
    listening = true;
  }
  function stop() {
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
    sendActiveContext: sendActiveContext2,
    sendConnection: sendConnection2
  };
}
function getDefaultWindow() {
  const g = globalThis;
  return g.window ?? null;
}
var activeMountedPlugin = null;
var openConversationBridgeRef = {
  current: null
};
function sendActiveContext(payload, target) {
  const emitter = target ?? activeMountedPlugin;
  return emitter ? emitter.sendActiveContext(payload) : false;
}
function sendConnection(state, target) {
  const emitter = target ?? activeMountedPlugin;
  return emitter ? emitter.sendConnection(state) : false;
}
function createBenchShellPlugin(options = {}) {
  const win = options.window !== void 0 ? options.window : getDefaultWindow();
  const allowedOrigin = resolveAllowedOrigin({
    allowedOrigin: options.allowedOrigin,
    host: options.host,
    window: win
  });
  const stylesheetHref = validateStylesheetHref(
    options.stylesheetHref ?? DEFAULT_STYLESHEET_HREF
  );
  const doc = options.document !== void 0 ? options.document : win?.document ?? null;
  const storage = options.storage !== void 0 ? options.storage : win?.localStorage ?? null;
  const capabilities = Object.freeze(
    mergeCapabilities(DEFAULT_CAPABILITIES, options.capabilities)
  );
  let activeHost = options.host;
  let mountGeneration = 0;
  let activeDispose = null;
  let isDisposed = false;
  const openConversationRef = { current: null };
  const isEmbedded = () => isWindowEmbedded(win);
  const hostKeepsSignIn = () => isEmbedded();
  const applyTheme = (theme) => applyAnvilTheme(theme, doc, storage);
  const ensureStylesheet = () => ensureThemeStylesheet(doc, stylesheetHref);
  const publishOpenConversation = (opener) => {
    if (isDisposed) {
      return;
    }
    openConversationRef.current = opener;
    openConversationBridgeRef.current = opener;
  };
  const bridge = win ? createRuntimeBridge({
    window: win,
    allowedOrigin,
    handlers: {
      onTheme(payload) {
        applyTheme(payload.theme);
        options.onTheme?.(payload);
      },
      onOpenConversation(payload) {
        const opener = openConversationRef.current ?? activeHost?.openConversation;
        opener?.(payload.conversationKey);
        options.onOpenConversation?.(payload);
      },
      onFocusWorktree(payload) {
        activeHost?.focusWorktree?.(payload);
        options.onFocusWorktree?.(payload);
      }
    }
  }) : null;
  const sendActiveContextFn = (payload) => bridge?.sendActiveContext(payload) ?? false;
  const sendConnectionFn = (state) => bridge?.sendConnection(state) ?? false;
  function wrapTitleBarView(BuiltIn) {
    const resolvedHook = activeHost?.useOpenConversation ?? options.useOpenConversation;
    return createTitleBarViewWrapper(BuiltIn, isEmbedded, {
      useOpenConversation: resolvedHook,
      onOpenConversationReady: publishOpenConversation
    });
  }
  let pluginInstance;
  function mount(host) {
    if (activeDispose) {
      activeDispose();
    }
    if (host) {
      activeHost = host;
    }
    ensureStylesheet();
    applyTheme(readRememberedTheme(storage));
    const generation = ++mountGeneration;
    isDisposed = false;
    const cleanups = [];
    if (bridge) {
      bridge.start();
      if (isEmbedded()) {
        bridge.sendReady({
          adapter: ADAPTER_ID,
          version: RUNTIME_VERSION,
          capabilities: { ...capabilities }
        });
      }
    }
    if (win) {
      const handleOnline = () => {
        sendConnectionFn("connected");
      };
      const handleOffline = () => {
        sendConnectionFn("offline");
      };
      win.addEventListener("online", handleOnline);
      win.addEventListener("offline", handleOffline);
      cleanups.push(() => {
        win.removeEventListener("online", handleOnline);
        win.removeEventListener("offline", handleOffline);
      });
    }
    const activeContextSub = activeHost?.onActiveContextChange ?? activeHost?.subscribeActiveContext;
    if (typeof activeContextSub === "function") {
      const unsub = activeContextSub((payload) => {
        sendActiveContextFn(payload);
      });
      if (typeof unsub === "function") {
        cleanups.push(unsub);
      }
    }
    const connectionSub = activeHost?.onConnectionChange ?? activeHost?.subscribeConnection;
    if (typeof connectionSub === "function") {
      const unsub = connectionSub((state) => {
        sendConnectionFn(state);
      });
      if (typeof unsub === "function") {
        cleanups.push(unsub);
      }
    }
    activeMountedPlugin = pluginInstance;
    let disposed = false;
    const dispose = () => {
      if (disposed || generation !== mountGeneration) {
        return;
      }
      disposed = true;
      isDisposed = true;
      if (activeDispose === dispose) {
        activeDispose = null;
      }
      for (const cleanup of cleanups) {
        cleanup();
      }
      bridge?.stop();
      if (openConversationBridgeRef.current === openConversationRef.current) {
        openConversationBridgeRef.current = null;
      }
      openConversationRef.current = null;
      if (activeMountedPlugin === pluginInstance) {
        activeMountedPlugin = null;
      }
    };
    activeDispose = dispose;
    return dispose;
  }
  function register2(host) {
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
    const titleBarWrapper = (BuiltIn) => wrapTitleBarView(BuiltIn);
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
      sendActiveContext: sendActiveContextFn,
      sendConnection: sendConnectionFn,
      dispose
    };
  }
  pluginInstance = {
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
    sendActiveContext: sendActiveContextFn,
    sendConnection: sendConnectionFn,
    register: register2,
    mount,
    bridge
  };
  return pluginInstance;
}
function register(host, options = {}) {
  const plugin = createBenchShellPlugin({
    ...options,
    host: options.host ?? host
  });
  plugin.register(host);
  return plugin;
}
var web_default = createBenchShellPlugin;
export {
  ADAPTER_ID,
  ALLOWED_BRIDGE_TYPES,
  DEFAULT_ALLOWED_ORIGIN,
  DEFAULT_CAPABILITIES,
  DEFAULT_STYLESHEET_HREF,
  INBOUND_BRIDGE_TYPES,
  OUTBOUND_BRIDGE_TYPES,
  PLUGIN_ID,
  RUNTIME_VERSION,
  SANDBOX_DATA_ROOT,
  THEME_LINK_ID,
  THEME_STORAGE_KEY,
  applyAnvilTheme,
  createBenchShellPlugin,
  createRuntimeBridge,
  createTitleBarViewWrapper,
  web_default as default,
  ensureThemeStylesheet,
  isWindowEmbedded,
  mergeCapabilities,
  normalizeWorktreePath,
  openConversationBridgeRef,
  parseRuntimeBridgeMessage,
  readRememberedTheme,
  register,
  resolveAllowedOrigin,
  sendActiveContext,
  sendConnection,
  validateAllowedOrigin,
  validateStylesheetHref
};
