import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire, registerHooks, stripTypeScriptTypes } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// Enable Node 24 built-in TS stripping for .tsx imports with zero external deps.
// Note: .js files (including dist/web.js) are NOT intercepted and load as pure browser ESM.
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
const distModule = await import("./dist/web.js");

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
  normalizeWorktreePath,
  parseRuntimeBridgeMessage,
  resolveAllowedOrigin,
  sendActiveContext,
  sendConnection,
  validateAllowedOrigin,
  validateStylesheetHref,
} = webModule;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginJsonPath = path.join(__dirname, "plugin.json");
const distWebPath = path.join(__dirname, "dist", "web.js");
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

function createMockWindow(
  embedded = true,
  location?: { origin?: string; href?: string; pathname?: string } | null,
) {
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

  if (location !== undefined) {
    win.location = location;
  }

  win.self = win;
  win.top = embedded ? parentWindow : win;
  win.parent = embedded ? parentWindow : win;

  function dispatchEvent(type: string, event: unknown) {
    const handlers = listeners.get(type);
    if (!handlers) return;
    for (const handler of [...handlers]) {
      handler(event);
    }
  }

  function dispatchMessage(event: { origin: string; source?: unknown; data: unknown }) {
    dispatchEvent("message", event);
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
    dispatchEvent,
    dispatchMessage,
  };
}

function relativeLuminance(hex: string): number {
  const normalized = hex.trim().toLowerCase();
  assert.match(normalized, /^#[0-9a-f]{6}$/, `expected 6-digit hex color, got "${hex}"`);
  const num = Number.parseInt(normalized.slice(1), 16);
  const channels = [(num >> 16) & 0xff, (num >> 8) & 0xff, num & 0xff].map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function extractCssCustomProperties(css: string, blockSelectorPrefix: string): Map<string, string> {
  const stripped = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const vars = new Map<string, string>();
  const blockRe = /([^{}]+)\{([^{}]+)\}/g;
  let match: RegExpExecArray | null;
  while ((match = blockRe.exec(stripped)) !== null) {
    const selector = match[1].trim();
    const body = match[2];
    if (!selector.includes(blockSelectorPrefix)) {
      continue;
    }
    const propRe = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
    let propMatch: RegExpExecArray | null;
    while ((propMatch = propRe.exec(body)) !== null) {
      vars.set(propMatch[1].trim(), propMatch[2].trim());
    }
  }
  return vars;
}

function resolveCssVar(vars: Map<string, string>, name: string, depth = 0): string {
  assert.ok(depth < 16, `cyclic CSS custom property ${name}`);
  const raw = vars.get(name);
  assert.ok(raw !== undefined, `missing CSS custom property ${name}`);
  const varRef = raw.match(/^var\((--[a-z0-9-]+)\)$/i);
  if (varRef) {
    return resolveCssVar(vars, varRef[1], depth + 1);
  }
  return raw;
}

function extractRuleSelectors(css: string): string[] {
  // Remove comments and @media wrappers while retaining inner rules.
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const unwrapped = withoutComments.replace(/@media[^{]*\{([\s\S]*?)\}\s*\}/g, "$1}");
  const selectors: string[] = [];
  const ruleRe = /([^{}@]+)\{[^{}]*\}/g;
  let match: RegExpExecArray | null;
  while ((match = ruleRe.exec(unwrapped)) !== null) {
    const rawList = match[1].trim();
    if (!rawList) continue;
    for (const part of rawList.split(",")) {
      const trimmed = part.trim();
      if (trimmed) {
        selectors.push(trimmed);
      }
    }
  }
  return selectors;
}

function loadOptionalReact19(): {
  React: {
    version: string;
    createElement: (...args: unknown[]) => unknown;
    useState: <T>(initial: T) => [T, (next: T) => void];
    useCallback: <T extends (...args: never[]) => unknown>(fn: T, deps: unknown[]) => T;
    useMemo: <T>(factory: () => T, deps: unknown[]) => T;
  };
  ReactDOMServer: {
    renderToStaticMarkup: (element: unknown) => string;
  };
} | null {
  const webPkgPath = path.resolve(__dirname, "../../web/package.json");
  const reactDir = path.resolve(__dirname, "../../web/node_modules/react");
  if (!fs.existsSync(webPkgPath) || !fs.existsSync(reactDir)) {
    return null;
  }
  const req = createRequire(webPkgPath);
  const React = req("react");
  const ReactDOMServer = req("react-dom/server");
  return { React, ReactDOMServer };
}

test("plugin.json manifest declares anvil.bench-shell with compiled ./dist/web.js and ./theme.css", () => {
  assert.equal(fs.existsSync(pluginJsonPath), true, "plugin.json must exist");
  const manifest = JSON.parse(fs.readFileSync(pluginJsonPath, "utf8")) as Record<string, unknown>;

  assert.equal(manifest.id, "anvil.bench-shell");
  assert.equal(typeof manifest.name, "string");
  assert.ok((manifest.name as string).trim().length > 0);
  assert.equal(typeof manifest.version, "string");
  assert.match(manifest.version as string, /^\d+\.\d+\.\d+$/);
  assert.equal(manifest.web, "./dist/web.js");
  assert.equal(
    String(manifest.web).endsWith(".tsx"),
    false,
    "plugin.json must never point to an uncompiled .tsx entrypoint",
  );
  assert.ok(Array.isArray(manifest.styles), "plugin.json must declare styles array");
  assert.deepEqual(manifest.styles, ["./theme.css"]);

  // Referenced files must exist on disk.
  assert.equal(
    fs.existsSync(path.resolve(__dirname, manifest.web as string)),
    true,
    "manifest.web target ./dist/web.js must exist",
  );
  for (const stylePath of manifest.styles as string[]) {
    assert.equal(
      fs.existsSync(path.resolve(__dirname, stylePath)),
      true,
      `manifest style ${stylePath} must exist`,
    );
  }
});

test("dist/web.js is valid self-contained browser ESM with zero TS/JSX syntax and matches web.tsx build", () => {
  assert.equal(fs.existsSync(distWebPath), true, "dist/web.js must exist");
  const distSource = fs.readFileSync(distWebPath, "utf8");

  // Must not contain TypeScript declarations, JSX tags, or external bare imports.
  assert.equal(/\bexport\s+interface\b|\bexport\s+type\b/.test(distSource), false);
  assert.equal(/<BuiltIn\b|<AnvilBenchTitleBarView\b/.test(distSource), false);
  assert.equal(/^\s*import\s+.*from\s+["'][^./]/m.test(distSource), false);

  // Module loaded natively by Node (without .tsx hook) exposes full API surface.
  assert.equal(distModule.PLUGIN_ID, PLUGIN_ID);
  assert.equal(distModule.ADAPTER_ID, ADAPTER_ID);
  assert.equal(distModule.RUNTIME_VERSION, RUNTIME_VERSION);
  assert.equal(typeof distModule.createBenchShellPlugin, "function");
  assert.equal(typeof distModule.createRuntimeBridge, "function");
  assert.equal(typeof distModule.register, "function");
  assert.equal(typeof distModule.resolveAllowedOrigin, "function");
  assert.equal(typeof distModule.sendActiveContext, "function");
  assert.equal(typeof distModule.sendConnection, "function");
  assert.equal(typeof distModule.normalizeWorktreePath, "function");

  // Deterministic drift guard when esbuild is installed under ../../web/node_modules.
  const esbuildBin = path.resolve(__dirname, "../../web/node_modules/.bin/esbuild");
  if (fs.existsSync(esbuildBin)) {
    const rebuilt = execFileSync(
      esbuildBin,
      [
        "web.tsx",
        "--bundle",
        "--format=esm",
        "--platform=browser",
        "--target=es2022",
      ],
      { cwd: __dirname, encoding: "utf8" },
    );
    assert.equal(
      distSource,
      rebuilt,
      "dist/web.js is out of sync with web.tsx; run npm --prefix plugins/anvil-bench-shell run build",
    );
  }
});

test("compiled dist/web.js invokes useOpenConversation() legally inside AnvilBenchTitleBarView render (React 19 + zero hook crash)", () => {
  const env = createMockWindow(true, {
    origin: "https://bench.example.test",
    pathname: "/_runtime/",
  });
  const openedConversations: string[] = [];
  let hookRenderCalls = 0;

  // Strict simulated dispatcher guard (runs even when React 19 is absent).
  let insideRender = false;
  let capturedWrapper:
    | ((BuiltIn: (props: Record<string, unknown>) => unknown) => (props: Record<string, unknown>) => unknown)
    | undefined;

  const react19 = loadOptionalReact19();

  const useOpenConversation = () => {
    hookRenderCalls += 1;
    if (react19) {
      // Real React 19 hooks — throws "Invalid hook call" if ever called outside render!
      const [prefix] = react19.React.useState("react19:");
      return react19.React.useCallback(
        (key: string) => {
          openedConversations.push(`${prefix}${key}`);
        },
        [prefix],
      );
    }
    if (!insideRender) {
      throw new Error("Invalid hook call: useOpenConversation invoked outside render");
    }
    return (key: string) => {
      openedConversations.push(`mock:${key}`);
    };
  };

  const plugin = distModule.createBenchShellPlugin({ window: env.win as never });
  const reg = plugin.register({
    useOpenConversation,
    TitleBarView: {
      wrap(wrapper: typeof capturedWrapper) {
        capturedWrapper = wrapper;
      },
    },
  });

  assert.ok(capturedWrapper, "TitleBarView wrapper must be registered");

  // Dispatching anvil:open-conversation BEFORE TitleBarView mounts must NOT invoke
  // the React hook inside the DOM event listener (zero crash!).
  assert.doesNotThrow(() => {
    env.dispatchMessage({
      origin: "https://bench.example.test",
      source: env.parentWindow,
      data: { type: "anvil:open-conversation", payload: { conversationKey: "before-mount" } },
    });
  });
  assert.equal(hookRenderCalls, 0, "useOpenConversation hook must never run inside postMessage listener");
  assert.deepEqual(openedConversations, []);

  // Mount AnvilBenchTitleBarView legally inside React 19 (or strict render guard).
  if (react19) {
    assert.ok(
      react19.React.version.startsWith("19."),
      `expected React 19, got ${react19.React.version}`,
    );
    const BuiltInTitleBar = (props: Record<string, unknown>) => {
      const label = react19.React.useMemo(
        () => `${String(props.connectionChip)}:${String(props.home)}:${String(props.account)}`,
        [props.connectionChip, props.home, props.account],
      );
      return react19.React.createElement(
        "header",
        { "data-anvil-titlebar": "true", "data-label": label },
        label,
      );
    };
    const WrappedTitleBar = capturedWrapper!(BuiltInTitleBar);
    const html = react19.ReactDOMServer.renderToStaticMarkup(
      react19.React.createElement(WrappedTitleBar, {
        home: { label: "Home" },
        account: { label: "Sign Out" },
        connectionChip: "connected",
      }),
    );
    assert.match(html, /data-anvil-titlebar="true"/);
    assert.match(html, /connected:null:null/);
  } else {
    const BuiltInTitleBar = (props: Record<string, unknown>) => props;
    const WrappedTitleBar = capturedWrapper!(BuiltInTitleBar);
    insideRender = true;
    try {
      const out = WrappedTitleBar({
        home: { label: "Home" },
        account: { label: "Sign Out" },
        connectionChip: "connected",
      }) as Record<string, unknown>;
      assert.equal(out.home, null);
      assert.equal(out.account, null);
    } finally {
      insideRender = false;
    }
  }

  assert.equal(hookRenderCalls, 1, "useOpenConversation hook must execute once during component render");
  assert.equal(typeof distModule.openConversationBridgeRef.current, "function");

  // Dispatching anvil:open-conversation now invokes the ref published during render,
  // without ever re-invoking the React hook inside the DOM message listener.
  env.dispatchMessage({
    origin: "https://bench.example.test",
    source: env.parentWindow,
    data: { type: "anvil:open-conversation", payload: { conversationKey: "bot-reviewer-01" } },
  });

  assert.equal(hookRenderCalls, 1, "postMessage handler must call ref, never re-invoke React hook");
  assert.deepEqual(openedConversations, [
    react19 ? "react19:bot-reviewer-01" : "mock:bot-reviewer-01",
  ]);

  reg.dispose();
  assert.equal(distModule.openConversationBridgeRef.current, null);

  // Re-rendering AnvilBenchTitleBarView after dispose() must NOT repopulate the bridge ref.
  if (react19) {
    const BuiltInTitleBar = (props: Record<string, unknown>) =>
      react19.React.createElement("header", { "data-after-dispose": "true" }, String(props.home));
    const WrappedAfterDispose = capturedWrapper!(BuiltInTitleBar);
    react19.ReactDOMServer.renderToStaticMarkup(
      react19.React.createElement(WrappedAfterDispose, { home: "Home", account: "Sign Out" }),
    );
  } else {
    const WrappedAfterDispose = capturedWrapper!((props: Record<string, unknown>) => props);
    insideRender = true;
    try {
      WrappedAfterDispose({ home: "Home", account: "Sign Out" });
    } finally {
      insideRender = false;
    }
  }
  assert.equal(
    distModule.openConversationBridgeRef.current,
    null,
    "renders after dispose() must not repopulate openConversationBridgeRef.current",
  );
});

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
  let capturedWrapper:
    | ((BuiltIn: (props: Record<string, unknown>) => unknown) => (props: Record<string, unknown>) => unknown)
    | undefined;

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
  assert.equal(
    validateStylesheetHref("/_pi-roam/plugins/anvil-bench-shell/theme.css"),
    "/_pi-roam/plugins/anvil-bench-shell/theme.css",
  );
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

test("theme.css enforces Blueprint Night primary button >= 4.5:1 WCAG AA contrast, zero bare button selectors, and zero external URLs", () => {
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

  // Exact WCAG 2.2 AA contrast ratio checks for Blueprint Night & Vellum Drafting buttons.
  const daylightVars = extractCssCustomProperties(themeCss, ':root[data-anvil-theme="vellum"]');
  const nightVars = extractCssCustomProperties(themeCss, ':root[data-anvil-theme="night"]');

  const nightPrimaryText = resolveCssVar(nightVars, "--semantic-color-text-on-accent");
  const nightPrimaryBg = resolveCssVar(nightVars, "--semantic-color-accent-primary");
  const nightPrimaryHoverBg = resolveCssVar(nightVars, "--semantic-color-accent-primary-hover");
  const nightPrimaryBorder = resolveCssVar(nightVars, "--semantic-color-accent-primary-border");
  const nightSurfaceBg = resolveCssVar(nightVars, "--semantic-color-bg-surface");

  const nightPrimaryCR = contrastRatio(nightPrimaryText, nightPrimaryBg);
  const nightPrimaryHoverCR = contrastRatio(nightPrimaryText, nightPrimaryHoverBg);
  const nightPrimaryBorderCR = contrastRatio(nightPrimaryBorder, nightSurfaceBg);

  assert.ok(
    nightPrimaryCR >= 4.5,
    `Blueprint Night primary button contrast (${nightPrimaryText} on ${nightPrimaryBg}) = ${nightPrimaryCR.toFixed(2)}:1, must be >= 4.5:1`,
  );
  assert.ok(
    nightPrimaryHoverCR >= 4.5,
    `Blueprint Night primary button hover contrast (${nightPrimaryText} on ${nightPrimaryHoverBg}) = ${nightPrimaryHoverCR.toFixed(2)}:1, must be >= 4.5:1`,
  );
  assert.ok(
    nightPrimaryBorderCR >= 3.0,
    `Blueprint Night primary button border vs surface (${nightPrimaryBorder} on ${nightSurfaceBg}) = ${nightPrimaryBorderCR.toFixed(2)}:1, must be >= 3.0:1`,
  );

  // Also check Night danger and Daylight primary/danger buttons.
  const nightDangerText = resolveCssVar(nightVars, "--semantic-color-text-on-danger");
  const nightDangerBg = resolveCssVar(nightVars, "--semantic-color-accent-danger");
  const nightDangerHoverBg = resolveCssVar(nightVars, "--semantic-color-accent-danger-hover");
  assert.ok(contrastRatio(nightDangerText, nightDangerBg) >= 4.5);
  assert.ok(contrastRatio(nightDangerText, nightDangerHoverBg) >= 4.5);

  const dayPrimaryText = resolveCssVar(daylightVars, "--semantic-color-text-on-accent");
  const dayPrimaryBg = resolveCssVar(daylightVars, "--semantic-color-accent-primary");
  const dayPrimaryHoverBg = resolveCssVar(daylightVars, "--semantic-color-accent-primary-hover");
  assert.ok(contrastRatio(dayPrimaryText, dayPrimaryBg) >= 4.5);
  assert.ok(contrastRatio(dayPrimaryText, dayPrimaryHoverBg) >= 4.5);

  const dayDangerText = resolveCssVar(daylightVars, "--semantic-color-text-on-danger");
  const dayDangerBg = resolveCssVar(daylightVars, "--semantic-color-accent-danger");
  const dayDangerHoverBg = resolveCssVar(daylightVars, "--semantic-color-accent-danger-hover");
  assert.ok(contrastRatio(dayDangerText, dayDangerBg) >= 4.5);
  assert.ok(contrastRatio(dayDangerText, dayDangerHoverBg) >= 4.5);

  // Strictly zero bare `button` element selectors (must be scoped to .anvil-btn / .pi-roam-btn).
  const selectors = extractRuleSelectors(themeCss);
  assert.ok(selectors.length > 0, "expected parsed CSS selectors");
  const bareButtonRe = /(?:^|[\s>+~])button(?=$|[\s:.[>+~])/i;
  for (const sel of selectors) {
    assert.equal(
      bareButtonRe.test(sel),
      false,
      `theme.css must never use bare button selector (found "${sel}")`,
    );
  }
  assert.ok(
    selectors.includes(".anvil-btn") && selectors.includes(".pi-roam-btn"),
    "theme.css must scope button styles to .anvil-btn and .pi-roam-btn",
  );
});

test("validateAllowedOrigin and resolveAllowedOrigin support dynamic single-origin /_runtime/ and loopback while failing closed", () => {
  assert.equal(validateAllowedOrigin(DEFAULT_ALLOWED_ORIGIN), "https://bench.example.test");
  assert.equal(
    validateAllowedOrigin("https://bench.example.test:8443"),
    "https://bench.example.test:8443",
  );
  assert.equal(validateAllowedOrigin("http://127.0.0.1:18468"), "http://127.0.0.1:18468");
  assert.equal(validateAllowedOrigin("http://[::1]:18468"), "http://[::1]:18468");

  const invalidOrigins = [
    "*",
    "null",
    "",
    "http://bench.example.test",
    "http://0.0.0.0:8080",
    "http://192.0.2.10:8080",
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

  // Dynamic resolution from window.location.origin (single-origin /_runtime/ embedding).
  const singleOriginEnv = createMockWindow(true, {
    origin: "https://custom.bench.example.test",
    pathname: "/_runtime/",
  });
  const plugin = createBenchShellPlugin({ window: singleOriginEnv.win as never });
  assert.equal(plugin.allowedOrigin, "https://custom.bench.example.test");
  assert.equal(plugin.bridge?.allowedOrigin, "https://custom.bench.example.test");

  // Local E2E loopback origin resolves dynamically.
  const loopbackEnv = createMockWindow(true, {
    origin: "http://127.0.0.1:18468",
    pathname: "/_runtime/",
  });
  const loopbackPlugin = createBenchShellPlugin({ window: loopbackEnv.win as never });
  assert.equal(loopbackPlugin.allowedOrigin, "http://127.0.0.1:18468");

  // Explicit host config overrides window.location.origin.
  assert.equal(
    resolveAllowedOrigin({
      host: { allowedOrigin: "https://override.example.test" },
      window: singleOriginEnv.win as never,
    }),
    "https://override.example.test",
  );

  // Fail closed when window.location.origin is opaque "null", "*", or non-loopback http:.
  for (const badOrigin of ["null", "*", "http://bench.example.test", "not-a-url", ""]) {
    const badEnv = createMockWindow(true, { origin: badOrigin });
    assert.throws(
      () => createBenchShellPlugin({ window: badEnv.win as never }),
      `must fail closed for window.location.origin="${badOrigin}"`,
    );
  }
});

test("RuntimeBridgeMessage schema validates all 6 allowed types, sandbox /sandbox/data/... worktree paths, optional branch, and rejects traversal/control chars", () => {
  assert.deepEqual(ALLOWED_BRIDGE_TYPES, [
    "anvil:theme",
    "anvil:open-conversation",
    "anvil:focus-worktree",
    "runtime:ready",
    "runtime:active-context",
    "runtime:connection",
  ]);

  // Direct normalizeWorktreePath coverage.
  assert.equal(
    normalizeWorktreePath("/sandbox/data/workspace.worktrees/wt-1"),
    "/sandbox/data/workspace.worktrees/wt-1",
  );
  assert.equal(
    normalizeWorktreePath("/sandbox/data/./workspace.worktrees//wt-1/"),
    "/sandbox/data/workspace.worktrees/wt-1",
  );
  assert.equal(normalizeWorktreePath("/sandbox/data/workspace"), "/sandbox/data/workspace");
  assert.equal(normalizeWorktreePath("worktrees/t507"), "worktrees/t507");
  assert.equal(normalizeWorktreePath("/etc/passwd"), null);
  assert.equal(normalizeWorktreePath("/sandbox/data/../etc/passwd"), null);
  assert.equal(normalizeWorktreePath("/sandbox/data/workspace/../../etc/passwd"), null);
  assert.equal(normalizeWorktreePath("/sandbox/data/.."), null);
  assert.equal(normalizeWorktreePath("/sandbox/data2/wt-1"), null);
  assert.equal(normalizeWorktreePath("//sandbox/data/wt-1"), null);
  assert.equal(normalizeWorktreePath(" /etc/passwd"), null);
  assert.equal(normalizeWorktreePath(" //evil/share"), null);
  assert.equal(normalizeWorktreePath("/sandbox/data/workspace.worktrees/wt-1 "), null);
  assert.equal(normalizeWorktreePath("/sandbox/data/wt\0evil"), null);
  assert.equal(normalizeWorktreePath("/sandbox/data/wt\nevil"), null);

  const validMessages = [
    { type: "anvil:theme", payload: { theme: "vellum" } },
    { type: "anvil:theme", payload: { theme: "night" } },
    { type: "anvil:open-conversation", payload: { conversationKey: "conv-bot-01" } },
    { type: "anvil:focus-worktree", payload: { path: "worktrees/t507", branch: "agent/t507" } },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1", branch: "agent/t902" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1", branch: "" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1" },
    },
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
    { type: "anvil:theme", payload: { theme: "night", extra: 1 } },
    { type: "anvil:open-conversation", payload: { conversationKey: "" } },
    { type: "anvil:open-conversation", payload: { conversationKey: "conv\n1" } },
    { type: "anvil:focus-worktree", payload: { path: "/etc/passwd", branch: "main" } },
    { type: "anvil:focus-worktree", payload: { path: " /etc/passwd", branch: "main" } },
    { type: "anvil:focus-worktree", payload: { path: " //evil/share", branch: "" } },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/../etc/passwd", branch: "main" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace/../../etc/passwd", branch: "" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/wt\0evil", branch: "main" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/wt\x1b[31m", branch: "main" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1", branch: "main\n" },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1", branch: 42 },
    },
    {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1", extra: true },
    },
    { type: "anvil:focus-worktree", payload: { path: "../escape", branch: "main" } },
    { type: "runtime:connection", payload: { state: "broken" } },
    { type: "runtime:ready", payload: { adapter: "pi-roam", version: "1.11.0", capabilities: {} } },
  ];

  for (const bad of invalidMessages) {
    assert.equal(parseRuntimeBridgeMessage(bad), null, `should reject ${JSON.stringify(bad)}`);
  }
});

test("postMessage bridge handles sandbox focus-worktree, drops foreign/traversal frames, and wires sendActiveContext/sendConnection telemetry", () => {
  const env = createMockWindow(true, {
    origin: "https://bench.example.test",
    pathname: "/_runtime/",
  });
  const receivedThemes: string[] = [];
  const openedConversations: string[] = [];
  const focusedWorktrees: Array<{ path: string; branch?: string }> = [];

  let emitHostContext: ((payload: { title: string; conversationKey: string }) => void) | undefined;
  let emitHostConn: ((state: "connected" | "reconnecting" | "offline") => void) | undefined;
  let contextUnsubbed = false;
  let connUnsubbed = false;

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

  const reg = plugin.register({
    openConversation(key) {
      openedConversations.push(`host:${key}`);
    },
    onActiveContextChange(cb) {
      emitHostContext = cb;
      return () => {
        contextUnsubbed = true;
      };
    },
    onConnectionChange(cb) {
      emitHostConn = cb;
      return () => {
        connUnsubbed = true;
      };
    },
  });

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

  // Foreign, wildcard, opaque "null", http://, spoofed-source, and traversal frames are silently dropped.
  const spoofedEvents = [
    { origin: "https://evil.example.test", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: "http://bench.example.test", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: "null", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: "*", source: env.parentWindow, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: { other: true }, data: { type: "anvil:theme", payload: { theme: "night" } } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: env.parentWindow, data: { type: "anvil:evil", payload: {} } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: env.parentWindow, data: { type: "anvil:theme", payload: "night" } },
    { origin: DEFAULT_ALLOWED_ORIGIN, source: env.parentWindow, data: { type: "runtime:connection", payload: { state: "offline" } } },
    {
      origin: DEFAULT_ALLOWED_ORIGIN,
      source: env.parentWindow,
      data: { type: "anvil:focus-worktree", payload: { path: "/etc/passwd", branch: "main" } },
    },
    {
      origin: DEFAULT_ALLOWED_ORIGIN,
      source: env.parentWindow,
      data: {
        type: "anvil:focus-worktree",
        payload: { path: "/sandbox/data/../etc/passwd", branch: "" },
      },
    },
  ];

  for (const event of spoofedEvents) {
    env.dispatchMessage(event);
  }

  assert.deepEqual(receivedThemes, []);
  assert.deepEqual(openedConversations, []);
  assert.deepEqual(focusedWorktrees, []);
  assert.equal(env.documentElement.getAttribute("data-anvil-theme"), "vellum");

  // Valid origin + parent source frames dispatch cleanly, including real WorktreeManager paths.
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
      payload: { path: "/sandbox/data/workspace.worktrees/wt-1", branch: "" },
    },
  });
  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: {
      type: "anvil:focus-worktree",
      payload: { path: "/sandbox/data/workspace.worktrees/wt-2", branch: "agent/t902" },
    },
  });

  assert.deepEqual(receivedThemes, ["night"]);
  assert.equal(env.documentElement.getAttribute("data-anvil-theme"), "night");
  assert.deepEqual(openedConversations, ["host:bot-prd-lead", "bot-prd-lead"]);
  assert.deepEqual(focusedWorktrees, [
    { path: "/sandbox/data/workspace.worktrees/wt-1", branch: "" },
    { path: "/sandbox/data/workspace.worktrees/wt-2", branch: "agent/t902" },
  ]);

  // Outbound runtime:active-context and runtime:connection via plugin, host lifecycle, window events, and module exports.
  assert.equal(
    plugin.sendActiveContext({ title: "Bench T902", conversationKey: "bot-prd-lead" }),
    true,
  );
  assert.equal(plugin.sendConnection("connected"), true);
  assert.equal(
    sendActiveContext({ title: "Module Export Context", conversationKey: "bot-verify" }),
    true,
  );
  assert.equal(sendConnection("reconnecting"), true);
  emitHostContext?.({ title: "Host Subscribed", conversationKey: "bot-host" });
  emitHostConn?.("connected");
  env.dispatchEvent("offline", {});
  env.dispatchEvent("online", {});

  assert.equal(env.posted.length, 9);
  assert.deepEqual(env.posted[1], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: {
      type: "runtime:active-context",
      payload: { title: "Bench T902", conversationKey: "bot-prd-lead" },
    },
  });
  assert.deepEqual(env.posted[2], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: { type: "runtime:connection", payload: { state: "connected" } },
  });
  assert.deepEqual(env.posted[3], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: {
      type: "runtime:active-context",
      payload: { title: "Module Export Context", conversationKey: "bot-verify" },
    },
  });
  assert.deepEqual(env.posted[4], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: { type: "runtime:connection", payload: { state: "reconnecting" } },
  });
  assert.deepEqual(env.posted[5], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: {
      type: "runtime:active-context",
      payload: { title: "Host Subscribed", conversationKey: "bot-host" },
    },
  });
  assert.deepEqual(env.posted[6], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: { type: "runtime:connection", payload: { state: "connected" } },
  });
  assert.deepEqual(env.posted[7], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: { type: "runtime:connection", payload: { state: "offline" } },
  });
  assert.deepEqual(env.posted[8], {
    targetOrigin: DEFAULT_ALLOWED_ORIGIN,
    message: { type: "runtime:connection", payload: { state: "connected" } },
  });

  // After dispose, inbound messages, window listeners, host subscriptions, and top-level helpers clean up.
  reg.dispose();
  assert.equal(contextUnsubbed, true);
  assert.equal(connUnsubbed, true);
  assert.equal(sendConnection("offline"), false);
  env.dispatchEvent("offline", {});
  assert.equal(env.posted.length, 9);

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

test("register wires TitleBarView hook opener + focusWorktree and treats cross-origin window.top SecurityError as embedded", () => {
  const env = createMockWindow(true, {
    origin: "https://bench.example.test",
    pathname: "/_runtime/",
  });
  Object.defineProperty(env.win, "top", {
    get() {
      throw new Error("Blocked a frame with origin from accessing a cross-origin frame");
    },
  });

  const openedViaHost: string[] = [];
  const focusedViaHost: Array<{ path: string; branch?: string }> = [];

  const plugin = createBenchShellPlugin({ window: env.win as never });
  const { wrapTitleBarView, dispose } = plugin.register({
    useOpenConversation: () => (key: string) => {
      openedViaHost.push(key);
    },
    focusWorktree: (payload) => {
      focusedViaHost.push(payload);
    },
  });

  assert.equal(plugin.isEmbedded(), true);
  assert.equal(plugin.hostKeepsSignIn(), true);

  // Mount wrapped TitleBarView so useOpenConversation() publishes the opener legally.
  const Wrapped = wrapTitleBarView((props) => props);
  Wrapped({ home: "Home", account: "Account" });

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
      payload: { path: "/sandbox/data/workspace.worktrees/wt-507", branch: "agent/t507" },
    },
  });

  assert.deepEqual(openedViaHost, ["conv-host-42"]);
  assert.deepEqual(focusedViaHost, [
    { path: "/sandbox/data/workspace.worktrees/wt-507", branch: "agent/t507" },
  ]);
  dispose();
});

test("repeated mount() cleans up prior listeners/subscriptions and stale dispose() does not tear down the newer active mount", () => {
  const env = createMockWindow(true, {
    origin: "https://bench.example.test",
    pathname: "/_runtime/",
  });

  let host1CtxEmit: ((payload: { title: string; conversationKey: string }) => void) | undefined;
  let host2CtxEmit: ((payload: { title: string; conversationKey: string }) => void) | undefined;
  let host1UnsubCount = 0;
  let host2UnsubCount = 0;
  const receivedThemes: string[] = [];

  const plugin = createBenchShellPlugin({
    window: env.win as never,
    onTheme(payload) {
      receivedThemes.push(payload.theme);
    },
  });

  const dispose1 = plugin.mount({
    onActiveContextChange(cb) {
      host1CtxEmit = cb;
      return () => {
        host1UnsubCount += 1;
      };
    },
  });

  // Second mount without calling dispose1() must clean up mount #1 first.
  const dispose2 = plugin.mount({
    onActiveContextChange(cb) {
      host2CtxEmit = cb;
      return () => {
        host2UnsubCount += 1;
      };
    },
  });

  assert.equal(host1UnsubCount, 1, "mount #2 must clean up mount #1 host subscription");
  assert.equal(host2UnsubCount, 0);

  // Calling stale dispose1() must be a no-op and leave mount #2 active.
  dispose1();
  assert.equal(host1UnsubCount, 1);
  assert.equal(host2UnsubCount, 0);

  // Single online event emits exactly ONE runtime:connection frame (zero duplicate listeners).
  const beforeOnline = env.posted.length;
  env.dispatchEvent("online", {});
  assert.equal(env.posted.length - beforeOnline, 1);
  assert.deepEqual(env.posted[env.posted.length - 1].message, {
    type: "runtime:connection",
    payload: { state: "connected" },
  });

  // Active host #2 subscription works, and bridge still processes inbound messages.
  const beforeCtx = env.posted.length;
  host2CtxEmit?.({ title: "Active Mount 2", conversationKey: "conv-2" });
  assert.equal(env.posted.length - beforeCtx, 1);
  assert.ok(host1CtxEmit !== undefined);

  env.dispatchMessage({
    origin: DEFAULT_ALLOWED_ORIGIN,
    source: env.parentWindow,
    data: { type: "anvil:theme", payload: { theme: "night" } },
  });
  assert.deepEqual(receivedThemes, ["night"]);

  // Disposing mount #2 cleanly tears down mount #2 (idempotent on repeat call).
  dispose2();
  dispose2();
  assert.equal(host2UnsubCount, 1);
  assert.equal(sendConnection("offline"), false);
});

test("wrapTitleBarView binds useOpenConversation once at wrap time so hook calls never flip conditionally across renders", () => {
  const env = createMockWindow(true, {
    origin: "https://bench.example.test",
    pathname: "/_runtime/",
  });
  let hookCalls = 0;

  // Wrapper created while host has no hook stays hookless even if a later mount supplies a hook.
  const plugin = createBenchShellPlugin({ window: env.win as never });
  const HooklessWrapped = plugin.wrapTitleBarView((props) => props);
  const dispose1 = plugin.mount({
    useOpenConversation: () => {
      hookCalls += 1;
      return () => {};
    },
  });
  HooklessWrapped({ home: "Home", account: "Account" });
  assert.equal(hookCalls, 0, "hookless wrapper must not start calling hooks after activeHost mutates");

  // Wrapper created while host has a hook keeps invoking it unconditionally even if activeHost swaps.
  const HookedWrapped = plugin.wrapTitleBarView((props) => props);
  HookedWrapped({ home: "Home", account: "Account" });
  assert.equal(hookCalls, 1);

  const dispose2 = plugin.mount({});
  HookedWrapped({ home: "Home", account: "Account" });
  assert.equal(hookCalls, 2, "hooked wrapper must invoke bound hook unconditionally across renders");

  dispose1();
  dispose2();
});
