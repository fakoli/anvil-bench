import assert from "node:assert/strict";
import fs from "node:fs";
import { registerHooks, stripTypeScriptTypes } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// Enable Node 24 built-in TS stripping for .tsx imports with zero external deps.
registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith(".tsx")) {
      const source = fs.readFileSync(fileURLToPath(url), "utf8");
      const stripped = stripTypeScriptTypes(source, {
        mode: "strip",
        sourceUrl: url,
      });
      return { format: "module", shortCircuit: true, source: stripped };
    }
    return nextLoad(url, context);
  },
});

const webModule = await import("./web.tsx");
const {
  ADAPTER_ID,
  ALLOWED_BRIDGE_TYPES,
  DEFAULT_ALLOWED_ORIGIN,
  DEFAULT_CAPABILITIES,
  DEFAULT_STYLESHEET_HREF,
  PLUGIN_ID,
  RUNTIME_VERSION,
  THEME_LINK_ID,
  THEME_STORAGE_KEY,
  createBenchShellPlugin,
  createRuntimeBridge,
  mergeCapabilities,
  parseRuntimeBridgeMessage,
  validateAllowedOrigin,
  validateStylesheetHref,
} = webModule;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const themeCssPath = path.join(__dirname, "theme.css");
const themeCss = fs.readFileSync(themeCssPath, "utf8");

interface MockElement {
  tagName: string;
  id: string;
  attributes: Map<string, string>;
  classes: Set<string>;
  setAttribute(name: string, value: string): void;
  getAttribute(name: string): string | null;
  classList: {
    add(...tokens: string[]): void;
    remove(...tokens: string[]): void;
    contains(token: string): boolean;
  };
}

function createMockElement(tagName: string): MockElement {
  const attributes = new Map<string, string>();
  const classes = new Set<string>();
  const el: MockElement = {
    tagName: tagName.toLowerCase(),
    id: "",
    attributes,
    classes,
    setAttribute(name: string, value: string) {
      attributes.set(name, value);
      if (name === "id") {
        el.id = value;
      }
    },
    getAttribute(name: string) {
      return attributes.get(name) ?? null;
    },
    classList: {
      add(...tokens: string[]) {
        for (const token of tokens) {
          classes.add(token);
        }
      },
      remove(...tokens: string[]) {
        for (const token of tokens) {
          classes.delete(token);
        }
      },
      contains(token: string) {
        return classes.has(token);
      },
    },
  };
  return el;
}

function createMockDom() {
  const headChildren: MockElement[] = [];
  const createdTags: string[] = [];
  const documentElement = createMockElement("html");

  const doc = {
    head: {
      children: headChildren,
      appendChild(node: MockElement) {
        headChildren.push(node);
        return node;
      },
    },
    documentElement,
    getElementById(id: string) {
      return headChildren.find((child) => child.id === id) ?? null;
    },
    createElement(tagName: string) {
      createdTags.push(tagName.toLowerCase());
      return createMockElement(tagName);
    },
  };

  return { doc, headChildren, createdTags, documentElement };
}

function createMockStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  return {
    store,
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

function createMockWindow(embedded = true) {
  const listeners = new Map<string, Set<(event: unknown) => void>>();
  const posted: Array<{ message: unknown; targetOrigin: string }> = [];

  const parentWindow = {
    postMessage(message: unknown, targetOrigin: string) {
      posted.push({ message, targetOrigin });
    },
  };

  const { doc, headChildren, createdTags, documentElement } = createMockDom();
  const storage = createMockStorage();

  const win: Record<string, unknown> = {
    document: doc,
    localStorage: storage,
    addEventListener(type: string, listener: (event: unknown) => void) {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      set.add(listener);
    },
    removeEventListener(type: string, listener: (event: unknown) => void) {
      listeners.get(type)?.delete(listener);
    },
  };

  win.self = win;
  win.top = embedded ? parentWindow : win;
  win.parent = embedded ? parentWindow : win;

  function dispatchMessage(event: { origin: string; source?: unknown; data: unknown }) {
    const handlers = listeners.get("message");
    if (!handlers) return;
    for (const handler of handlers) {
      handler(event);
    }
  }

  return {
    win,
    parentWindow,
    posted,
    doc,
    headChildren,
    createdTags,
    documentElement,
    storage,
    dispatchMessage,
  };
}

test("HostKeepsSignIn suppresses duplicate sign-out when embedded and allows standalone", () => {
  const embeddedEnv = createMockWindow(true);
  let registeredSignInFn: (() => boolean) | undefined;
  const plugin = createBenchShellPlugin({ window: embeddedEnv.win as never });

  plugin.register({
    HostKeepsSignIn: {
      register(fn) {
        registeredSignInFn = fn;
      },
    },
  });

  assert.equal(plugin.id, PLUGIN_ID);
  assert.equal(plugin.adapter, ADAPTER_ID);
  assert.equal(plugin.version, RUNTIME_VERSION);
  assert.equal(typeof registeredSignInFn, "function");
  assert.equal(registeredSignInFn?.(), true);
  assert.equal(plugin.hostKeepsSignIn(), true);

  const standaloneEnv = createMockWindow(false);
  const standalonePlugin = createBenchShellPlugin({ window: standaloneEnv.win as never });
  assert.equal(standalonePlugin.hostKeepsSignIn(), false);
});

test("TitleBarView wrapper sets home: null and account: null in embedded mode while preserving other props", () => {
  const embeddedEnv = createMockWindow(true);
  let capturedWrapper: ((BuiltIn: (props: Record<string, unknown>) => unknown) => (props: Record<string, unknown>) => unknown) | undefined;

  const plugin = createBenchShellPlugin({ window: embeddedEnv.win as never });
  plugin.register({
    TitleBarView: {
      wrap(wrapper) {
        capturedWrapper = wrapper as typeof capturedWrapper;
      },
    },
  });

  assert.ok(capturedWrapper, "TitleBarView wrapper should be registered");

  const BuiltIn = (props: Record<string, unknown>) => props;
  const Wrapped = capturedWrapper!(BuiltIn);

  const rendered = Wrapped({
    home: { label: "Home" },
    account: { label: "Sign Out" },
    connectionChip: "connected",
    viewItems: ["chat", "files"],
  }) as Record<string, unknown>;

  assert.equal(rendered.home, null);
  assert.equal(rendered.account, null);
  assert.equal(rendered.connectionChip, "connected");
  assert.deepEqual(rendered.viewItems, ["chat", "files"]);

  // Standalone mode leaves home and account untouched.
  const standaloneEnv = createMockWindow(false);
  const standalonePlugin = createBenchShellPlugin({ window: standaloneEnv.win as never });
  const StandaloneWrapped = standalonePlugin.wrapTitleBarView(BuiltIn);
  const standaloneRendered = StandaloneWrapped({
    home: { label: "Home" },
    account: { label: "Sign Out" },
    connectionChip: "connected",
  }) as Record<string, unknown>;

  assert.deepEqual(standaloneRendered.home, { label: "Home" });
  assert.deepEqual(standaloneRendered.account, { label: "Sign Out" });
});

test("Zero inline <style> injection: mounts self-hosted theme.css <link> and toggles classes/attributes", () => {
  const env = createMockWindow(true);
  const plugin = createBenchShellPlugin({ window: env.win as never });
  const dispose = plugin.mount();

  assert.equal(
    env.createdTags.includes("style"),
    false,
    "must never create inline <style> elements",
  );
  assert.equal(env.headChildren.length, 1);
  const link = env.headChildren[0];
  assert.equal(link.tagName, "link");
  assert.equal(link.id, THEME_LINK_ID);
  assert.equal(link.getAttribute("rel"), "stylesheet");
  assert.equal(link.getAttribute("href"), DEFAULT_STYLESHEET_HREF);

  // Default theme is Vellum Drafting daylight.
  assert.equal(env.documentElement.getAttribute("data-anvil-theme"), "vellum");
  assert.equal(env.documentElement.getAttribute("data-theme"), "light");
  assert.equal(env.documentElement.classList.contains("anvil-theme-vellum"), true);
  assert.equal(env.storage.getItem(THEME_STORAGE_KEY), "vellum");

  // Switching to Blueprint Night updates attributes, classes, and remembered theme.
  assert.equal(plugin.applyTheme("night"), true);
  assert.equal(env.documentElement.getAttribute("data-anvil-theme"), "night");
  assert.equal(env.documentElement.getAttribute("data-theme"), "dark");
  assert.equal(env.documentElement.classList.contains("anvil-theme-night"), true);
  assert.equal(env.documentElement.classList.contains("anvil-theme-vellum"), false);
  assert.equal(env.storage.getItem(THEME_STORAGE_KEY), "night");

  // Re-mounting is idempotent (no duplicate <link> elements).
  const dispose2 = plugin.mount();
  assert.equal(env.headChildren.length, 1);
  dispose2();
  dispose();
});

test("validateStylesheetHref rejects external URLs, backslash authority, encoded traversal, and control chars", () => {
  assert.equal(validateStylesheetHref("/_pi-roam/plugins/anvil-bench-shell/theme.css"), "/_pi-roam/plugins/anvil-bench-shell/theme.css");
  assert.equal(validateStylesheetHref("./theme.css"), "./theme.css");

  const invalidHrefs = [
    "https://cdn.example.test/theme.css",
    "http://bench.example.test/theme.css",
    "//cdn.example.test/theme.css",
    "/\\evil.example.test/theme.css",
    "./\\evil.example.test/theme.css",
    "/%2e%2e/other.css",
    "/%2E%2E/other.css",
    "/a%2fb/theme.css",
    "/a%5cb/theme.css",
    "/%ZZ/theme.css",
    "/theme.css?x=1",
    "/theme.css#frag",
    "/theme.css\u0000",
    "data:text/css,body{}",
    "javascript:alert(1)",
    "/../etc/passwd.css",
    "/theme.js",
    "",
  ];
  for (const href of invalidHrefs) {
    assert.throws(() => validateStylesheetHref(href), `should reject ${href}`);
  }
});

test("mergeCapabilities ignores explicit undefined overrides and still emits runtime:ready", () => {
  const merged = mergeCapabilities(DEFAULT_CAPABILITIES, {
    theme_sync: undefined,
    guest_invites: false,
  });
  assert.equal(merged.theme_sync, true);
  assert.equal(merged.guest_invites, false);

  assert.throws(
    () => mergeCapabilities(DEFAULT_CAPABILITIES, { theme_sync: "yes" as never }),
    TypeError,
  );

  const env = createMockWindow(true);
  const plugin = createBenchShellPlugin({
    window: env.win as never,
    capabilities: { theme_sync: undefined, native_swarm_board: false },
  });
  const dispose = plugin.mount();

  assert.equal(env.posted.length, 1);
  assert.equal(env.posted[0].targetOrigin, DEFAULT_ALLOWED_ORIGIN);
  assert.deepEqual(env.posted[0].message, {
    type: "runtime:ready",
    payload: {
      adapter: ADAPTER_ID,
      version: RUNTIME_VERSION,
      capabilities: {
        ...DEFAULT_CAPABILITIES,
        native_swarm_board: false,
      },
    },
  });

  // Also verify bridge.sendReady with explicit undefined override does not suppress message.
  assert.equal(
    plugin.bridge?.sendReady({ capabilities: { deep_link_conversation: undefined } }),
    true,
  );
  assert.equal(env.posted.length, 2);
  dispose();
});

test("theme.css defines Vellum Drafting daylight, Blueprint Night, hover contrast, 12px floor, 3px amber focus ring, and zero external URLs", () => {
  // Daylight Vellum Drafting required palette
  for (const hex of ["#0e1b2a", "#f0f4f8", "#fafcfe", "#b83226", "#0f766e"]) {
    assert.ok(themeCss.includes(hex), `theme.css missing daylight token ${hex}`);
  }
  // Blueprint Night required palette
  for (const hex of ["#09121d", "#0d1826", "#122133"]) {
    assert.ok(themeCss.includes(hex), `theme.css missing night token ${hex}`);
  }
  // Focus ring & minimum font size
  assert.ok(themeCss.includes("#f5ad35"), "theme.css missing focus amber #f5ad35");
  assert.match(themeCss, /outline:\s*3px\s+solid\s+var\(--semantic-color-focus-ring\)/);
  assert.match(themeCss, /--semantic-font-size-min:\s*12px/);
  // Explicit :hover text color rules
  assert.match(themeCss, /:hover:not\(:disabled\)\s*\{[^}]*color:\s*var\(--semantic-color-text-/s);
  // Elanor semantic overrides
  assert.ok(themeCss.includes("--semantic-color-bg-canvas"));
  assert.ok(themeCss.includes("--semantic-color-text-primary"));
  // Zero external URLs / CDNs
  assert.equal(/https?:\/\//i.test(themeCss), false, "theme.css must contain zero external http/https URLs");
  assert.equal(/@import/i.test(themeCss), false, "theme.css must not use @import");
  assert.equal(/url\(/i.test(themeCss), false, "theme.css must not reference external url()");
});

test("validateAllowedOrigin strictly pins canonical HTTPS origins and rejects unsafe origins", () => {
  assert.equal(validateAllowedOrigin(DEFAULT_ALLOWED_ORIGIN), "https://bench.example.test");
  assert.equal(validateAllowedOrigin("https://bench.example.test:8443"), "https://bench.example.test:8443");

  const invalidOrigins = [
    "*",
    "null",
    "",
    "http://bench.example.test",
    "https://*.example.test",
    "https://user:pass@bench.example.test",
    "https://bench.example.test/",
    "https://bench.example.test/path",
    "https://bench.example.test?a=1",
    "https://bench.example.test#hash",
    " https://bench.example.test",
    "javascript:alert(1)",
  ];
  for (const origin of invalidOrigins) {
    assert.throws(() => validateAllowedOrigin(origin), `should reject origin "${origin}"`);
  }
});

test("RuntimeBridgeMessage schema validates all 6 allowed types and rejects invalid shapes", () => {
  assert.deepEqual(ALLOWED_BRIDGE_TYPES, [
    "anvil:theme",
    "anvil:open-conversation",
    "anvil:focus-worktree",
    "runtime:ready",
    "runtime:active-context",
    "runtime:connection",
  ]);

  const validMessages = [
    { type: "anvil:theme", payload: { theme: "vellum" } },
    { type: "anvil:theme", payload: { theme: "night" } },
    { type: "anvil:open-conversation", payload: { conversationKey: "conv-bot-01" } },
    { type: "anvil:focus-worktree", payload: { path: "worktrees/t507", branch: "agent/t507" } },
    {
      type: "runtime:ready",
      payload: {
        adapter: "pi-roam",
        version: "1.11.0",
        capabilities: { ...DEFAULT_CAPABILITIES },
      },
    },
    {
      type: "runtime:active-context",
      payload: { title: "Swarm Board", conversationKey: "conv-bot-01" },
    },
    { type: "runtime:connection", payload: { state: "connected" } },
    { type: "runtime:connection", payload: { state: "reconnecting" } },
    { type: "runtime:connection", payload: { state: "offline" } },
  ];

  for (const msg of validMessages) {
    assert.deepEqual(parseRuntimeBridgeMessage(msg), msg);
  }

  const invalidMessages: unknown[] = [
    null,
    "anvil:theme",
    [],
    { type: "anvil:unknown", payload: {} },
    { type: "anvil:theme", payload: null },
    { type: "anvil:theme", payload: ["night"] },
    { type: "anvil:theme", payload: { theme: "neon" } },
    { type: "anvil:theme", payload: { theme: "night" }, extra: true },
    { type: "anvil:open-conversation", payload: { conversationKey: "" } },
    { type: "anvil:focus-worktree", payload: { path: "/etc/passwd", branch: "main" } },
    { type: "anvil:focus-worktree", payload: { path: "../escape", branch: "main" } },
    { type: "anvil:focus-worktree", payload: { path: "wt/a", branch: "" } },
    { type: "runtime:connection", payload: { state: "broken" } },
    { type: "runtime:ready", payload: { adapter: "pi-roam", version: "1.11.0", capabilities: {} } },
  ];

  for (const bad of invalidMessages) {
    assert.equal(parseRuntimeBridgeMessage(bad), null, `should reject ${JSON.stringify(bad)}`);
  }
});

test("postMessage bridge silently drops foreign/wildcard/null origins and mismatched sources, and pins exact targetOrigin outbound", () => {
  const env = createMockWindow(true);
  const receivedThemes: string[] = [];
  const openedConversations: string[] = [];
  const focusedWorktrees: Array<{ path: string; branch: string }> = [];

  const plugin = createBenchShellPlugin({
    window: env.win as never,
    onTheme(payload) {
      receivedThemes.push(payload.theme);
    },
    onOpenConversation(payload) {
      openedConversations.push(payload.conversationKey);
    },
    onFocusWorktree(payload) {
      focusedWorktrees.push(payload);
    },
  });

  const dispose = plugin.mount();

  // Mount emits runtime:ready with exact allowedOrigin (never "*").
  assert.equal(env.posted.length, 1);
  assert.equal(env.posted[0].targetOrigin, DEFAULT_ALLOWED_ORIGIN);
  assert.notEqual(env.posted[0].targetOrigin, "*");
  assert.deepEqual(env.posted[0].message, {
    type: "runtime:ready",
    payload: {
      adapter: ADAPTER_ID,
      version: RUNTIME_VERSION,
      capabilities: { ...DEFAULT_CAPABILITIES },
    },
  });

  // Foreign, wildcard, opaque "null", http://, and spoofed-source frames are silently dropped.
  const spoofedEvents = [
    { origin: "https://evil.example.test", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: "http://bench.example.test", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: "null", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: "*", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: { other: true }, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: env.parentWindow, data: { type: "anvil:evil", payload: {} } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: env.parentWindow, data: { type: "anvil:theme", payload: "night" } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: env.parentWindow, data: { type: "runtime:connection", payload: { state: "offline" } } },
  ];

  for (const event of spoofedEvents) {
    env.dispatchMessage(event);
  }

  assert.deepEqual(receivedThemes, []);
  assert.deepEqual(openedConversations, []);
  assert.deepEqual(focusedWorktrees, []);
  assert.equal(env.documentElement.getAttribute("data-anvil-theme"), "vellum");

  // Valid origin + parent source frames dispatch cleanly.
  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: { type: "anvil:theme", payload: { theme: "night" } },
  });
  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: { type: "anvil:open-conversation", payload: { conversationKey: "bot-prd-lead" } },
  });
  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: {
      type: "anvil:focus-worktree",
      payload: { path: "worktrees/wt-t507", branch: "agent/t507" },
    },
  });

  assert.deepEqual(receivedThemes, ["night"]);
  assert.equal(env.documentElement.getAttribute("data-anvil-theme"), "night");
  assert.deepEqual(openedConversations, ["bot-prd-lead"]);
  assert.deepEqual(focusedWorktrees, [{ path: "worktrees/wt-t507", branch: "agent/t507" }]);

  // Outbound runtime:active-context and runtime:connection always use exact allowedOrigin.
  assert.equal(
    plugin.bridge?.sendActiveContext({ title: "Bench T507", conversationKey: "bot-prd-lead" }),
    true,
  );
  assert.equal(plugin.bridge?.sendConnection("connected"), true);

  assert.equal(env.posted.length, 3);
  assert.equal(env.posted[1].targetOrigin, DEFAULT_ALLOWED_ORIGIN);
  assert.deepEqual(env.posted[1].message, {
    type: "runtime:active-context",
    payload: { title: "Bench T507", conversationKey: "bot-prd-lead" },
  });
  assert.equal(env.posted[2].targetOrigin, DEFAULT_ALLOWED_ORIGIN);
  assert.deepEqual(env.posted[2].message, {
    type: "runtime:connection",
    payload: { state: "connected" },
  });

  // After dispose, inbound messages are no longer handled.
  dispose();
  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: { type: "anvil:theme", payload: { theme: "vellum" } },
  });
  assert.deepEqual(receivedThemes, ["night"]);
});

test("createRuntimeBridge supports explicit custom HTTPS allowedOrigin and rejects wildcard", () => {
  const env = createMockWindow(true);
  const customOrigin = "https://staging.bench.example.test";
  const received: string[] = [];

  const bridge = createRuntimeBridge({
    window: env.win as never,
    allowedOrigin: customOrigin,
    handlers: {
      onTheme(payload) {
        received.push(payload.theme);
      },
    },
  });

  bridge.start();
  // Default origin is now rejected because customOrigin is pinned.
  assert.equal(
    bridge.handleMessage({
      origin: DEFAULT_ALLOWED_ORIGIN,
      source: env.parentWindow,
      data: { type: "anvil:theme", payload: { theme: "night" } },
    }),
    false,
  );
  // Custom origin is accepted.
  assert.equal(
    bridge.handleMessage({
      origin: customOrigin,
      source: env.parentWindow,
      data: { type: "anvil:theme", payload: { theme: "night" } },
    }),
    true,
  );
  assert.deepEqual(received, ["night"]);

  assert.equal(bridge.sendConnection("reconnecting"), true);
  assert.equal(env.posted[0].targetOrigin, customOrigin);
  bridge.stop();
});

test("register wires host useOpenConversation and focusWorktree and treats cross-origin window.top SecurityError as embedded", () => {
  const env = createMockWindow(true);
  Object.defineProperty(env.win, "top", {
    get() {
      throw new Error("Blocked a frame with origin from accessing a cross-origin frame");
    },
  });

  const openedViaHost: string[] = [];
  const focusedViaHost: Array<{ path: string; branch: string }> = [];

  const plugin = createBenchShellPlugin({ window: env.win as never });
  const { dispose } = plugin.register({
    useOpenConversation: () => (key: string) => {
      openedViaHost.push(key);
    },
    focusWorktree: (payload) => {
      focusedViaHost.push(payload);
    },
  });

  assert.equal(plugin.isEmbedded(), true);
  assert.equal(plugin.hostKeepsSignIn(), true);

  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: { type: "anvil:open-conversation", payload: { conversationKey: "conv-host-42" } },
  });
  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: {
      type: "anvil:focus-worktree",
      payload: { path: "wt/task-507", branch: "agent/t507" },
    },
  });

  assert.deepEqual(openedViaHost, ["conv-host-42"]);
  assert.deepEqual(focusedViaHost, [{ path: "wt/task-507", branch: "agent/t507" }]);
  dispose();
});

