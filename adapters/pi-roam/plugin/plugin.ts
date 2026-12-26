import type { IncomingMessage, ServerResponse } from "node:http";
import {
  AnvilConnectRuntime,
  DEFAULT_ACCESS_STORE_PATH,
  DEFAULT_PUBLIC_KEY_PATH,
  DEFAULT_SANDBOX_CONFIG_PATH,
  DEFAULT_THEME_CSS_PATH,
  FileAccessStore,
  MAX_POST_BODY_BYTES,
  PROVIDER_ID,
  REDEEM_PATH,
  SIGN_IN_PREFIX,
  THEME_CSS_PATH,
} from "./server.ts";
import type {
  AnvilConnectOptions,
  AuthResponse,
  RequestLike,
} from "./server.ts";

export const PLUGIN_ID = "anvil.connect";
export {
  DEFAULT_ACCESS_STORE_PATH,
  DEFAULT_PUBLIC_KEY_PATH,
  DEFAULT_SANDBOX_CONFIG_PATH,
  DEFAULT_THEME_CSS_PATH,
  FileAccessStore,
  MAX_POST_BODY_BYTES,
  PROVIDER_ID,
  REDEEM_PATH,
  SIGN_IN_PREFIX,
  THEME_CSS_PATH,
};

export interface SignInProviderRegistration {
  id: string;
  pluginId: string;
  prefix: string;
  redeemPath: string;
  adminOnly: boolean;
  allowsInvites: boolean;
  handleRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  authenticateRequest: (req: RequestLike) => Promise<AuthResponse>;
}

export interface SignInProviderRegistry {
  register?: (provider: SignInProviderRegistration) => void;
  set?: (id: string, provider: SignInProviderRegistration) => void;
}

export interface PiRoamHostContext {
  SignInProviders?: SignInProviderRegistry;
  signInProviders?: SignInProviderRegistry;
  registerSignInProvider?: (provider: SignInProviderRegistration) => void;
}

export interface AnvilConnectPlugin {
  readonly id: string;
  readonly providerId: string;
  readonly signInPrefix: string;
  readonly redeemPath: string;
  readonly runtime: AnvilConnectRuntime;
  readonly provider: SignInProviderRegistration;
  register(host: PiRoamHostContext): SignInProviderRegistration;
}

function resolveDefaultOptions(
  options: AnvilConnectOptions = {},
): AnvilConnectOptions {
  const accessStorePath =
    options.accessStore !== undefined
      ? options.accessStorePath
      : (options.accessStorePath ??
        process.env.ANVIL_CONNECT_ACCESS_STORE_PATH ??
        DEFAULT_ACCESS_STORE_PATH);
  const themeCssPath =
    options.themeCssPath ??
    (process.env.ANVIL_BENCH_THEME_CSS_PATH || undefined);
  return {
    ...options,
    publicKeyPath:
      options.publicKeyPath ??
      process.env.ANVIL_CONNECT_PUBKEY_PATH ??
      DEFAULT_PUBLIC_KEY_PATH,
    sandboxConfigPath:
      options.sandboxConfigPath ??
      process.env.ANVIL_CONNECT_SANDBOX_CONFIG_PATH ??
      DEFAULT_SANDBOX_CONFIG_PATH,
    accessStorePath,
    themeCssPath,
  };
}

/**
 * Thin Pi Roam plugin entrypoint wiring the Ed25519 ari1 verifier in server.ts
 * into Pi Roam's SignInProviders registry under provider id "anvil-connect".
 */
export function createAnvilConnectPlugin(
  options: AnvilConnectOptions = {},
): AnvilConnectPlugin {
  const runtime = new AnvilConnectRuntime(resolveDefaultOptions(options));
  const provider: SignInProviderRegistration = {
    id: PROVIDER_ID,
    pluginId: PLUGIN_ID,
    prefix: SIGN_IN_PREFIX,
    redeemPath: REDEEM_PATH,
    adminOnly: runtime.sandbox.admin_only,
    allowsInvites: !runtime.sandbox.admin_only,
    handleRequest: runtime.handleRequest,
    authenticateRequest: (req: RequestLike) => runtime.authenticateRequest(req),
  };

  return {
    id: PLUGIN_ID,
    providerId: PROVIDER_ID,
    signInPrefix: SIGN_IN_PREFIX,
    redeemPath: REDEEM_PATH,
    runtime,
    provider,
    register(host: PiRoamHostContext): SignInProviderRegistration {
      if (typeof host.registerSignInProvider === "function") {
        host.registerSignInProvider(provider);
        return provider;
      }
      const registry = host.SignInProviders ?? host.signInProviders;
      if (registry && typeof registry.register === "function") {
        registry.register(provider);
        return provider;
      }
      if (registry && typeof registry.set === "function") {
        registry.set(provider.id, provider);
        return provider;
      }
      throw new Error(
        "anvil.connect: Pi Roam host context does not expose SignInProviders registry",
      );
    },
  };
}

export function register(
  host: PiRoamHostContext,
  options: AnvilConnectOptions = {},
): AnvilConnectPlugin {
  const plugin = createAnvilConnectPlugin(options);
  plugin.register(host);
  return plugin;
}

export default createAnvilConnectPlugin;
