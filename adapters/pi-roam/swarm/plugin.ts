/**
 * Pi Roam plugin entrypoint and standalone supervised daemon CLI for
 * `anvil.swarm` (`plugin.json` id: `"anvil.swarm"`).
 *
 * Binds:
 * - `SqliteSwarmStore` (`node:sqlite` WAL at `/sandbox/data/d/anvil-swarm/swarm.db`)
 * - `SwarmHttpServer` (`/api/v1/swarms*` HTTP/SSE/replay on `/.openshell/run/swarm.sock`
 *   and optional strictly loopback `127.0.0.1:<port>`)
 * - `SwarmWakeCarrier` & `SwarmStallMonitor` (durable `@mention` wakeups)
 * - `RoleInheritanceRegistry` & `SwarmWorkerExtension` (`@earendil-works/pi-durable`
 *   worker prompt/tool/budget/turn-lock binding)
 *
 * Can be loaded as a Pi Roam plugin (`createAnvilSwarmPlugin` / `register`) OR
 * executed directly under `entrypoint.sh` supervision:
 *   `node plugin.ts [--chat] [--db <path>] [--socket <path> | --no-socket] [--host 127.0.0.1 --port <port>]`
 *   `node plugin.ts --healthcheck [--socket <path> | --host 127.0.0.1 --port <port>]`
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { request as httpRequest } from "node:http";
import { isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BOARD_CHORD_KIND,
  CHORD_KIND_BOARD,
  CHORD_KIND_POLICY,
  CHORD_KIND_ROLE,
  POLICY_CHORD_KIND,
  ROLE_CHORD_KIND,
} from "./contract.ts";
import type { ChordKindDescriptor } from "./contract.ts";
import {
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_SSE_KEEPALIVE_MS,
  DEFAULT_SWARM_SOCKET_MODE,
  DEFAULT_SWARM_SOCKET_PATH,
  HEALTHZ_PATH,
  SwarmHttpServer,
} from "./http-server.ts";
import type {
  SwarmHttpServerOptions,
  SwarmServerAddresses,
} from "./http-server.ts";
import { createProjects, type ProjectOptions } from "./projects.ts";
import { createChannelChat } from "./chat.ts";
import { RoleInheritanceRegistry } from "./roles.ts";
import type { SwarmStore } from "./server.ts";
import {
  DEFAULT_SWARM_DB_PATH,
  SqliteSwarmStore,
} from "./sqlite-store.ts";
import type { SqliteSwarmStoreOptions } from "./sqlite-store.ts";
import { SwarmStallMonitor } from "./wake.ts";
import type {
  SwarmStallMonitorOptions,
  SwarmWakeCarrier,
  SwarmWakeCarrierOptions,
} from "./wake.ts";
import { SwarmWorkerExtension } from "./worker.ts";
import type { WorktreeManager } from "./worktree.ts";

export const PLUGIN_ID = "anvil.swarm";

export {
  CHORD_KIND_BOARD,
  CHORD_KIND_POLICY,
  CHORD_KIND_ROLE,
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_SSE_KEEPALIVE_MS,
  DEFAULT_SWARM_DB_PATH,
  DEFAULT_SWARM_SOCKET_MODE,
  DEFAULT_SWARM_SOCKET_PATH,
  HEALTHZ_PATH,
  SqliteSwarmStore,
  SwarmHttpServer,
};

export interface ChordKindRegistry {
  register?: (descriptor: ChordKindDescriptor<unknown>) => void;
  set?: (kind: string, descriptor: ChordKindDescriptor<unknown>) => void;
}

export interface PiDurableHostBinding {
  registerExtension?: (extension: SwarmWorkerExtension) => void;
  use?: (extension: SwarmWorkerExtension) => void;
  extensions?: {
    register?: (extension: SwarmWorkerExtension) => void;
    set?: (name: string, extension: SwarmWorkerExtension) => void;
  };
}

export interface PiSwarmHostContext {
  ChordKinds?: ChordKindRegistry;
  chordKinds?: ChordKindRegistry;
  registerChordKind?: (descriptor: ChordKindDescriptor<unknown>) => void;
  piDurable?: PiDurableHostBinding;
  durable?: PiDurableHostBinding;
  registerExtension?: (extension: SwarmWorkerExtension) => void;
  extensions?: PiDurableHostBinding["extensions"];
}

export interface AnvilSwarmPluginOptions {
  readonly dbPath?: string;
  readonly socketPath?: string | null;
  readonly socketMode?: number;
  readonly tcpHost?: string;
  readonly tcpPort?: number;
  readonly maxBodyBytes?: number;
  readonly sseKeepaliveMs?: number;
  readonly allowedCallerRoles?: readonly string[];
  readonly seedRolesOnInit?: boolean;
  readonly startStallMonitor?: boolean;
  readonly storeOptions?: Omit<
    SqliteSwarmStoreOptions,
    "dbPath" | "seedRolesOnInit"
  >;
  readonly chatFetch?: typeof fetch;
  readonly requireBridgePeer?: boolean;
  readonly projects?: ProjectOptions;
  readonly wakeOptions?: Omit<
    SwarmWakeCarrierOptions,
    "store" | "initialDeliveredKeys"
  >;
  readonly monitorOptions?: Omit<SwarmStallMonitorOptions, "store">;
  readonly worktreeManager?: WorktreeManager;
}

export interface AnvilSwarmPluginRegistration {
  readonly pluginId: string;
  readonly chordKinds: readonly string[];
  readonly workerExtension: SwarmWorkerExtension;
}

export interface AnvilSwarmPlugin {
  readonly id: string;
  readonly sqliteStore: SqliteSwarmStore;
  readonly store: SwarmStore;
  readonly wakeCarrier: SwarmWakeCarrier;
  readonly stallMonitor: SwarmStallMonitor;
  readonly roleRegistry: RoleInheritanceRegistry;
  readonly workerExtension: SwarmWorkerExtension;
  readonly httpServer: SwarmHttpServer;
  readonly chordKinds: readonly ChordKindDescriptor<unknown>[];
  register(host: PiSwarmHostContext): AnvilSwarmPluginRegistration;
  start(): Promise<SwarmServerAddresses>;
  stop(): Promise<void>;
}

function resolveEnvOptions(
  options: AnvilSwarmPluginOptions = {},
): AnvilSwarmPluginOptions {
  const envDbPath = process.env.ANVIL_SWARM_DB_PATH?.trim() || undefined;
  const envSocketRaw = process.env.ANVIL_SWARM_SOCKET?.trim();
  const envSocketPath =
    envSocketRaw === undefined || envSocketRaw === ""
      ? undefined
      : envSocketRaw.toLowerCase() === "none"
        ? null
        : envSocketRaw;
  const envHost = process.env.ANVIL_SWARM_HOST?.trim() || undefined;
  const envPortRaw = process.env.ANVIL_SWARM_PORT?.trim();
  let envPort: number | undefined;
  if (envPortRaw !== undefined && envPortRaw !== "") {
    if (!/^[0-9]+$/.test(envPortRaw)) {
      throw new Error(`Invalid ANVIL_SWARM_PORT "${envPortRaw}"`);
    }
    envPort = Number.parseInt(envPortRaw, 10);
  }
  const envKeepaliveRaw = process.env.ANVIL_SWARM_SSE_KEEPALIVE_MS?.trim();
  let envKeepaliveMs: number | undefined;
  if (envKeepaliveRaw !== undefined && envKeepaliveRaw !== "") {
    if (!/^[0-9]+$/.test(envKeepaliveRaw)) {
      throw new Error(`Invalid ANVIL_SWARM_SSE_KEEPALIVE_MS "${envKeepaliveRaw}"`);
    }
    envKeepaliveMs = Number.parseInt(envKeepaliveRaw, 10);
  }

  return {
    ...options,
    dbPath: options.dbPath ?? envDbPath ?? DEFAULT_SWARM_DB_PATH,
    socketPath:
      options.socketPath !== undefined
        ? options.socketPath
        : envSocketPath !== undefined
          ? envSocketPath
          : options.tcpPort !== undefined || envPort !== undefined
            ? null
            : DEFAULT_SWARM_SOCKET_PATH,
    tcpHost: options.tcpHost ?? envHost,
    tcpPort: options.tcpPort ?? envPort,
    sseKeepaliveMs:
      options.sseKeepaliveMs ?? envKeepaliveMs ?? DEFAULT_SSE_KEEPALIVE_MS,
    seedRolesOnInit: options.seedRolesOnInit ?? true,
  };
}

function registerChordDescriptor(
  host: PiSwarmHostContext,
  descriptor: ChordKindDescriptor<unknown>,
): boolean {
  if (typeof host.registerChordKind === "function") {
    host.registerChordKind(descriptor);
    return true;
  }
  const registry = host.ChordKinds ?? host.chordKinds;
  if (registry && typeof registry.register === "function") {
    registry.register(descriptor);
    return true;
  }
  if (registry && typeof registry.set === "function") {
    registry.set(descriptor.kind, descriptor);
    return true;
  }
  return false;
}

function registerWorkerExtension(
  host: PiSwarmHostContext,
  extension: SwarmWorkerExtension,
): boolean {
  const durable = host.piDurable ?? host.durable;
  if (durable) {
    if (typeof durable.registerExtension === "function") {
      durable.registerExtension(extension);
      return true;
    }
    if (typeof durable.use === "function") {
      durable.use(extension);
      return true;
    }
    if (durable.extensions && typeof durable.extensions.register === "function") {
      durable.extensions.register(extension);
      return true;
    }
    if (durable.extensions && typeof durable.extensions.set === "function") {
      durable.extensions.set(extension.name, extension);
      return true;
    }
  }
  if (typeof host.registerExtension === "function") {
    host.registerExtension(extension);
    return true;
  }
  if (host.extensions && typeof host.extensions.register === "function") {
    host.extensions.register(extension);
    return true;
  }
  if (host.extensions && typeof host.extensions.set === "function") {
    host.extensions.set(extension.name, extension);
    return true;
  }
  return false;
}

/**
 * Creates a complete `anvil.swarm` plugin instance binding `SqliteSwarmStore`,
 * `SwarmWakeCarrier`, `SwarmStallMonitor`, `RoleInheritanceRegistry`,
 * `SwarmWorkerExtension` (`pi-durable`), and `SwarmHttpServer`.
 */
export function createAnvilSwarmPlugin(
  options: AnvilSwarmPluginOptions = {},
): AnvilSwarmPlugin {
  const resolved = resolveEnvOptions(options);
  const userOnPersistenceError = resolved.storeOptions?.onPersistenceError;
  const sqliteStore = new SqliteSwarmStore({
    ...resolved.storeOptions,
    dbPath: resolved.dbPath,
    seedRolesOnInit: resolved.seedRolesOnInit,
    onPersistenceError: (err, event) => {
      if (userOnPersistenceError) {
        userOnPersistenceError(err, event);
      } else {
        process.stderr.write(
          `anvil.swarm: persistence error during ${event.type}: ${err instanceof Error ? err.message : String(err)}\n`,
        );
      }
    },
  });

  const store = sqliteStore.store;
  const chat = resolved.chatFetch ? createChannelChat(
    store, resolved.chatFetch,
    (boardId, name, replying) => {
      projects?.chatActivity(boardId, name, replying);
      httpServer.setAgentActivity(boardId, name, replying);
    },
    (boardId, name) => projects?.assignment(boardId, name),
    (boardId, ids) => projects?.attachments(boardId,ids),
    boardId => projects?.status(boardId),
  ) : null;
  const wakeCarrier = sqliteStore.createWakeCarrier(chat
    ? { ...resolved.wakeOptions, onWake: chat.onWake, routeToCoordinator: true }
    : resolved.wakeOptions);
  const stallMonitor = new SwarmStallMonitor({
    ...resolved.monitorOptions,
    store,
  });
  const roleRegistry = new RoleInheritanceRegistry(store);
  const workerExtension = new SwarmWorkerExtension({
    store,
    roleRegistry,
    worktreeManager: resolved.worktreeManager,
  });

  const projects = resolved.projects && resolved.chatFetch
    ? createProjects(resolved.projects, store, resolved.chatFetch) : undefined;
  const httpOpts: SwarmHttpServerOptions = {
    projects,
    store,
    sqliteStore,
    socketPath: resolved.socketPath,
    socketMode: resolved.socketMode,
    tcpHost: resolved.tcpHost,
    tcpPort: resolved.tcpPort,
    maxBodyBytes: resolved.maxBodyBytes,
    sseKeepaliveMs: resolved.sseKeepaliveMs,
    allowedCallerRoles: resolved.allowedCallerRoles,
    agentChat: chat !== null,
    requireBridgePeer: resolved.requireBridgePeer,
  };
  const httpServer = new SwarmHttpServer(httpOpts);

  const chordKinds: readonly ChordKindDescriptor<unknown>[] = Object.freeze([
    ROLE_CHORD_KIND as ChordKindDescriptor<unknown>,
    BOARD_CHORD_KIND as ChordKindDescriptor<unknown>,
    POLICY_CHORD_KIND as ChordKindDescriptor<unknown>,
  ]);

  let stopped = false;

  return {
    id: PLUGIN_ID,
    sqliteStore,
    store,
    wakeCarrier,
    stallMonitor,
    roleRegistry,
    workerExtension,
    httpServer,
    chordKinds,

    register(host: PiSwarmHostContext): AnvilSwarmPluginRegistration {
      let boundAny = false;
      for (const descriptor of chordKinds) {
        if (registerChordDescriptor(host, descriptor)) {
          boundAny = true;
        }
      }
      if (registerWorkerExtension(host, workerExtension)) {
        boundAny = true;
      }
      if (!boundAny) {
        throw new Error(
          "anvil.swarm: host context exposes neither ChordKinds nor pi-durable extension registry",
        );
      }
      return {
        pluginId: PLUGIN_ID,
        chordKinds: chordKinds.map((d) => d.kind),
        workerExtension,
      };
    },

    async start(): Promise<SwarmServerAddresses> {
      stopped = false;
      wakeCarrier.start();
      if (resolved.startStallMonitor) {
        stallMonitor.start();
      }
      try {
        return await httpServer.start();
      } catch (err) {
        stallMonitor.stop();
        wakeCarrier.stop();
        throw err;
      }
    },

    async stop(): Promise<void> {
      if (stopped) {
        return;
      }
      stopped = true;
      stallMonitor.stop();
      wakeCarrier.stop();
      projects?.stop();
      chat?.stop();
      workerExtension.dispose();
      try {
        await httpServer.close();
      } finally {
        sqliteStore.close();
      }
    },
  };
}

export function register(
  host: PiSwarmHostContext,
  options: AnvilSwarmPluginOptions = {},
): AnvilSwarmPlugin {
  const plugin = createAnvilSwarmPlugin(options);
  plugin.register(host);
  return plugin;
}

export default createAnvilSwarmPlugin;

// -----------------------------------------------------------------------------
// Supervised Daemon CLI Entrypoint (used by guest entrypoint.sh in T805)
// -----------------------------------------------------------------------------

interface ParsedCliArgs {
  healthcheck: boolean;
  chat?: boolean;
  dbPath?: string;
  socketPath?: string | null;
  tcpHost?: string;
  tcpPort?: number;
  sseKeepaliveMs?: number;
  seedRolesOnInit?: boolean;
  startStallMonitor?: boolean;
  timeoutMs: number;
}

function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const parsed: ParsedCliArgs = {
    healthcheck: false,
    timeoutMs: 1500,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const nextValue = (): string => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for flag ${arg}`);
      }
      i += 1;
      return argv[i];
    };

    switch (arg) {
      case "--chat":
        parsed.chat = true;
        break;
      case "--healthcheck":
        parsed.healthcheck = true;
        break;
      case "--db":
        parsed.dbPath = nextValue();
        break;
      case "--socket":
        parsed.socketPath = nextValue();
        break;
      case "--no-socket":
        parsed.socketPath = null;
        break;
      case "--host":
        parsed.tcpHost = nextValue();
        break;
      case "--port": {
        const raw = nextValue();
        if (!/^[0-9]+$/.test(raw)) {
          throw new Error(`Invalid --port value "${raw}"`);
        }
        parsed.tcpPort = Number.parseInt(raw, 10);
        break;
      }
      case "--keepalive-ms": {
        const raw = nextValue();
        if (!/^[0-9]+$/.test(raw)) {
          throw new Error(`Invalid --keepalive-ms value "${raw}"`);
        }
        parsed.sseKeepaliveMs = Number.parseInt(raw, 10);
        break;
      }
      case "--timeout-ms": {
        const raw = nextValue();
        if (!/^[1-9][0-9]*$/.test(raw)) {
          throw new Error(`Invalid --timeout-ms value "${raw}"`);
        }
        parsed.timeoutMs = Number.parseInt(raw, 10);
        break;
      }
      case "--seed-roles":
        parsed.seedRolesOnInit = true;
        break;
      case "--no-seed-roles":
        parsed.seedRolesOnInit = false;
        break;
      case "--stall-monitor":
        parsed.startStallMonitor = true;
        break;
      default:
        throw new Error(`Unknown flag "${arg}"`);
    }
  }

  return parsed;
}

async function runHealthcheck(args: ParsedCliArgs): Promise<number> {
  const resolved = resolveEnvOptions({
    socketPath: args.socketPath,
    tcpHost: args.tcpHost,
    tcpPort: args.tcpPort,
  });
  const socketPath = resolved.socketPath ?? null;
  const tcpHost = resolved.tcpHost ?? "127.0.0.1";
  const tcpPort = resolved.tcpPort;

  if (socketPath === null && tcpPort === undefined) {
    process.stderr.write("anvil.swarm healthcheck: specify --socket or --port\n");
    return 1;
  }
  if (socketPath === null && tcpHost !== "127.0.0.1") {
    process.stderr.write(`anvil.swarm healthcheck: refusing non-loopback host "${tcpHost}"\n`);
    return 1;
  }

  return await new Promise<number>((resolveCode) => {
    const reqOpts =
      socketPath !== null
        ? { socketPath, path: HEALTHZ_PATH, method: "GET", agent: false }
        : { host: tcpHost, port: tcpPort, path: HEALTHZ_PATH, method: "GET", agent: false };

    const req = httpRequest(reqOpts, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        if (body.length < 4096) {
          body += chunk;
        }
      });
      res.on("end", () => {
        if (res.statusCode !== 200) {
          resolveCode(1);
          return;
        }
        try {
          const parsed = JSON.parse(body) as { status?: unknown };
          resolveCode(parsed.status === "ok" ? 0 : 1);
        } catch {
          resolveCode(1);
        }
      });
    });

    req.setTimeout(args.timeoutMs, () => {
      req.destroy();
      resolveCode(1);
    });
    req.on("error", () => resolveCode(1));
    req.end();
  });
}

export function configuredRepositories(raw = "{}"): Record<string, string> {
  let repositories;
  try {
    repositories = JSON.parse(raw);
  } catch {
    throw new Error("ANVIL_CHANNEL_REPOSITORIES must be a JSON object");
  }
  if (!repositories || typeof repositories !== "object" || Array.isArray(repositories) ||
      Object.values(repositories).some(path => typeof path !== "string" || !isAbsolute(path))) {
    throw new Error("ANVIL_CHANNEL_REPOSITORIES must map channel IDs to absolute paths");
  }
  return repositories;
}

async function runCli(argv: readonly string[]): Promise<void> {
  const args = parseCliArgs(argv);
  if (args.healthcheck) {
    const code = await runHealthcheck(args);
    process.exitCode = code;
    return;
  }

  const plugin = createAnvilSwarmPlugin({
    chatFetch: args.chat ? fetch : undefined,
    requireBridgePeer: args.chat,
    projects: args.chat && process.env.ANVIL_CHANNEL_PROJECTS ? {
      root: resolve(process.env.ANVIL_CHANNEL_PROJECTS),
      binary: process.env.ANVIL_RS_BIN ?? "/opt/anvil-rs/bin/anvil-rs",
      scorePython: process.env.ANVIL_SCORE_PYTHON,
      repositories: configuredRepositories(process.env.ANVIL_CHANNEL_REPOSITORIES),
      guestProxy: true,
      models: ["anvil/llm.primary", "anvil/llm.secondary"],
    } : undefined,
    dbPath: args.dbPath,
    socketPath: args.socketPath,
    tcpHost: args.tcpHost,
    tcpPort: args.tcpPort,
    sseKeepaliveMs: args.sseKeepaliveMs,
    seedRolesOnInit: args.seedRolesOnInit ?? true,
    startStallMonitor: args.startStallMonitor ?? true,
  });

  let shuttingDown = false;
  const shutdown = (signalName: string): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    process.stderr.write(`anvil.swarm: received ${signalName}, shutting down\n`);
    void plugin
      .stop()
      .then(() => {
        process.exit(0);
      })
      .catch((err) => {
        process.stderr.write(
          `anvil.swarm: shutdown error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
        process.exit(1);
      });
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  const addrs = await plugin.start();
  const listenSummary = [
    addrs.socketPath ? `unix://${addrs.socketPath}` : null,
    addrs.tcpAddress ? `http://${addrs.tcpAddress.host}:${addrs.tcpAddress.port}` : null,
  ]
    .filter((entry): entry is string => entry !== null)
    .join(", ");
  process.stderr.write(
    `anvil.swarm: listening on ${listenSummary} (db=${plugin.sqliteStore.dbPath})\n`,
  );
}

function isMainModule(): boolean {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);
  } catch {
    return false;
  }
}

if (isMainModule()) {
  void runCli(process.argv.slice(2)).catch((err) => {
    process.stderr.write(
      `anvil.swarm: fatal error: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(1);
  });
}
