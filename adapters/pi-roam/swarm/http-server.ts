/**
 * HTTP/SSE Unix domain socket (and optional loopback `127.0.0.1` TCP) daemon
 * for `anvil.swarm`, matching `internal/swarmbridge/bridge.go` routes verbatim.
 *
 * Security invariants:
 * - Binds `/.openshell/run/swarm.sock` (`0660`, `<= 104` bytes, symlink-safe
 *   ancestor verification, `ECONNREFUSED`-only stale socket cleanup) and
 *   optional strictly loopback `127.0.0.1:<port>` TCP listener (rejecting all
 *   non-loopback bind addresses fail-closed).
 * - Requires verified caller headers on every request (except `/healthz`):
 *   `X-Anvil-Caller-Sub` (and/or `X-Anvil-Caller-Principal` as sent by
 *   `internal/swarmbridge/bridge.go`, matching `^human:[0-9a-f]{64}$` and
 *   identical if both present) AND `X-Anvil-Caller-Role` (`member`, `admin`,
 *   `operator`) — failing closed (`401`/`403`) on missing, duplicate, or
 *   malformed headers.
 * - Bounds request bodies (`<= 1 MiB` default), enforces strict JSON parsing
 *   and single `Content-Type: application/json`, emits `15s` `: keepalive\n\n`
 *   SSE heartbeats, honors `Last-Event-ID` + `?since=` resumption, scrubs
 *   secrets on `/replay`, and cleanly closes SSE streams + unlinks its own
 *   socket on shutdown.
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, lstatSync, unlinkSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { createConnection } from "node:net";
import type { AddressInfo } from "node:net";
import { ChannelFileError } from "./channel-files.ts";
import { ownerMessage } from "./repository-review.ts";
import { channelCoordinator, channelRoster, describePrompt } from "./agent-prompt.ts";
import { ProjectError, validChannelFolder, type createProjects } from "./projects.ts";
import { dirname } from "node:path";

import {
  CHAT_LIMITS,
  validParticipation,
  validResponseLength,
  validWorkTools,
  validThinking,
  validInstructions,
  validTrigger,
  CONTRACT_LIMITS,
  ContractValidationError,
  codePointLength,
} from "./contract.ts";
import type {
  BoardPost,
  BoardPostKind,
  PolicyConfig,
  RoleBudget,
  RoleSpec,
  SwarmBoard,
  SwarmMember,
  SwarmStatus,
  WorkspaceMode,
} from "./contract.ts";
import { PolicyViolationError } from "./policy.ts";
import { ReplayError, exportBoardReplayFromStore } from "./replay.ts";
import { SwarmStore, SwarmStoreError } from "./server.ts";
import type { SwarmStoreEvent } from "./server.ts";
import { SqliteSwarmStore, SqliteSwarmStoreError } from "./sqlite-store.ts";

export const DEFAULT_SWARM_SOCKET_PATH = "/.openshell/run/swarm.sock";
export const DEFAULT_SWARM_SOCKET_MODE = 0o660;
export const MAX_UNIX_SOCKET_PATH_BYTES = 104;
export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
export const DEFAULT_SSE_KEEPALIVE_MS = 15_000;
export const DEFAULT_SWARM_API_PREFIX = "/api/v1/swarms";
export const HEALTHZ_PATH = "/healthz";

export const HEADER_CALLER_SUB = "x-anvil-caller-sub";
export const HEADER_CALLER_PRINCIPAL = "x-anvil-caller-principal";
export const HEADER_CALLER_ROLE = "x-anvil-caller-role";
export const HEADER_CALLER_USERNAME = "x-anvil-caller-username";
export const HEADER_SANDBOX_ID = "x-anvil-sandbox-id";

export const CALLER_SUB_PATTERN = /^human:[0-9a-f]{64}$/;
export const ALLOWED_CALLER_ROLES = Object.freeze([
  "member",
  "admin",
  "operator",
] as const);

const ALLOWED_CALLER_ROLE_SET = new Set<string>(ALLOWED_CALLER_ROLES);
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const SAFE_MEMBER_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const SAFE_SANDBOX_ID_RE = /^[A-Za-z0-9._-]{1,48}$/;
const NON_NEG_INT_RE = /^[0-9]{1,19}$/;
const ALLOWED_POST_KINDS = new Set<string>([
  "message",
  "brief",
  "decision",
  "review",
  "budget",
  "system",
]);
const ALLOWED_MEMBER_ACTIONS = new Set<string>([
  "hire",
  "pause",
  "resume",
  "archive",
  "restore",
  "model",
  "set_model",
  "budget",
  "set_budget",
  "update_budget",
]);

export type SwarmHttpServerErrorCode =
  | "UNSAFE_SOCKET_PATH"
  | "SOCKET_IN_USE"
  | "NON_LOOPBACK_BIND"
  | "INVALID_CONFIG"
  | "ALREADY_STARTED";

export class SwarmHttpServerError extends Error {
  readonly code: SwarmHttpServerErrorCode;

  constructor(code: SwarmHttpServerErrorCode, message: string) {
    super(message);
    this.name = "SwarmHttpServerError";
    this.code = code;
  }
}

export interface VerifiedCaller {
  readonly sub: string;
  readonly role: string;
  readonly username: string | null;
  readonly sandboxId: string | null;
  readonly postFrom: string;
  readonly viewerId: string;
}

export interface SwarmHttpServerOptions {
  readonly projects?: ReturnType<typeof createProjects>;
  readonly agentChat?: boolean;
  readonly requireBridgePeer?: boolean;
  readonly store: SwarmStore;
  /** Optional backing SQLite store checked on `/healthz` and persistence failures. */
  readonly sqliteStore?: SqliteSwarmStore;
  /** Unix domain socket path. Pass `null` to disable UDS when binding loopback TCP only. */
  readonly socketPath?: string | null;
  /** File mode applied to the bound Unix socket. Default `0o660`. */
  readonly socketMode?: number;
  /** Optional loopback TCP host. MUST be `"127.0.0.1"` when set. */
  readonly tcpHost?: string;
  /** Optional loopback TCP port (`0` for ephemeral port, or `1..65535`). */
  readonly tcpPort?: number;
  /** Maximum request body size in bytes. Default `1048576` (1 MiB). */
  readonly maxBodyBytes?: number;
  /** SSE `: keepalive\n\n` interval in milliseconds. Default `15000`. */
  readonly sseKeepaliveMs?: number;
  /** Allowed `X-Anvil-Caller-Role` values. Default `["member", "admin", "operator"]`. */
  readonly allowedCallerRoles?: readonly string[];
}

export interface SwarmServerAddresses {
  readonly socketPath: string | null;
  readonly tcpAddress: { host: string; port: number } | null;
}

interface ActiveSseClient {
  readonly boardId: string;
  readonly res: ServerResponse;
  readonly keepaliveTimer: ReturnType<typeof setInterval>;
  lastSentSeq: number;
  closed: boolean;
  close(): void;
}

interface HttpErrorPayload {
  error: string;
  message: string;
}

class HttpRequestError extends Error {
  readonly status: number;
  readonly errorCode: string;

  constructor(status: number, errorCode: string, message: string) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
    this.errorCode = errorCode;
  }
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function tryLstat(targetPath: string) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (
      typeof err === "object" &&
      err !== null &&
      "code" in err &&
      (err as { code?: unknown }).code === "ENOENT"
    ) {
      return null;
    }
    throw err;
  }
}

/**
 * Validates that a Unix domain socket path is absolute, `<= 104` UTF-8 bytes,
 * has no `..` / `//` / control characters, has zero symlinked ancestor
 * directories, and its parent directory exists as a real directory.
 */
export function validateUnixSocketPath(socketPath: string): string {
  if (typeof socketPath !== "string" || socketPath.length === 0) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      "Unix socket path must be a non-empty absolute path",
    );
  }
  if (socketPath.trim() !== socketPath || hasControlChars(socketPath)) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      "Unix socket path contains whitespace or control characters",
    );
  }
  if (!socketPath.startsWith("/") || socketPath === "/" || socketPath.endsWith("/")) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Unix socket path "${socketPath}" must be an absolute file path`,
    );
  }
  if (socketPath.includes("//") || socketPath.includes("\\")) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Unix socket path "${socketPath}" contains forbidden path separators`,
    );
  }
  const byteLen = Buffer.byteLength(socketPath, "utf8");
  if (byteLen > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Unix socket path "${socketPath}" is ${byteLen} bytes, exceeding ${MAX_UNIX_SOCKET_PATH_BYTES}-byte POSIX sun_path limit`,
    );
  }

  const segments = socketPath.slice(1).split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new SwarmHttpServerError(
        "UNSAFE_SOCKET_PATH",
        `Unix socket path "${socketPath}" contains unsafe traversal segment`,
      );
    }
  }

  const parentSegments = segments.slice(0, -1);
  let cur = "";
  for (const seg of parentSegments) {
    cur = `${cur}/${seg}`;
    const st = tryLstat(cur);
    if (st === null) {
      throw new SwarmHttpServerError(
        "UNSAFE_SOCKET_PATH",
        `Unix socket parent directory "${cur}" does not exist`,
      );
    }
    if (st.isSymbolicLink()) {
      throw new SwarmHttpServerError(
        "UNSAFE_SOCKET_PATH",
        `Refusing symlinked ancestor directory "${cur}" for socket "${socketPath}"`,
      );
    }
    if (!st.isDirectory()) {
      throw new SwarmHttpServerError(
        "UNSAFE_SOCKET_PATH",
        `Unix socket ancestor "${cur}" is not a directory`,
      );
    }
  }

  const parentDir = dirname(socketPath);
  const parentStat = tryLstat(parentDir);
  if (parentStat === null || parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Unix socket parent directory "${parentDir}" is missing or unsafe`,
    );
  }

  return socketPath;
}

/**
 * Checks an existing path at `socketPath` and removes it ONLY if it is a
 * non-symlink Unix socket whose connect probe fails specifically with
 * `ECONNREFUSED`. Live sockets, symlinks, and non-socket files fail closed.
 */
async function prepareUnixSocketPath(socketPath: string): Promise<void> {
  validateUnixSocketPath(socketPath);

  const st = tryLstat(socketPath);
  if (st === null) {
    return;
  }
  if (st.isSymbolicLink()) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Refusing symlinked socket path "${socketPath}"`,
    );
  }
  if (!st.isSocket()) {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Refusing non-socket entry at "${socketPath}"`,
    );
  }

  const probeResult = await new Promise<"alive" | "econnrefused" | string>(
    (resolve) => {
      let settled = false;
      const sock = createConnection({ path: socketPath });
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          sock.destroy();
          resolve("timeout");
        }
      }, 500);
      timer.unref();

      sock.once("connect", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          sock.destroy();
          resolve("alive");
        }
      });
      sock.once("error", (err: NodeJS.ErrnoException) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          sock.destroy();
          if (err.code === "ECONNREFUSED") {
            resolve("econnrefused");
          } else {
            resolve(err.code ?? err.message);
          }
        }
      });
    },
  );

  if (probeResult === "alive") {
    throw new SwarmHttpServerError(
      "SOCKET_IN_USE",
      `Active listener already bound to Unix socket "${socketPath}"`,
    );
  }
  if (probeResult !== "econnrefused") {
    throw new SwarmHttpServerError(
      "UNSAFE_SOCKET_PATH",
      `Refusing to unlink socket "${socketPath}" (probe returned "${probeResult}" instead of ECONNREFUSED)`,
    );
  }

  // Re-verify non-symlink socket right before unlinking stale leaf.
  const recheck = tryLstat(socketPath);
  if (recheck !== null) {
    if (recheck.isSymbolicLink() || !recheck.isSocket()) {
      throw new SwarmHttpServerError(
        "UNSAFE_SOCKET_PATH",
        `Refusing to unlink non-socket or symlinked leaf at "${socketPath}"`,
      );
    }
    unlinkSync(socketPath);
  }
}

function getRawHeaderValues(req: IncomingMessage, lowerName: string): string[] {
  const values: string[] = [];
  const raw = req.rawHeaders;
  if (Array.isArray(raw) && raw.length > 0) {
    for (let i = 0; i + 1 < raw.length; i += 2) {
      if (raw[i].toLowerCase() === lowerName) {
        values.push(raw[i + 1]);
      }
    }
    return values;
  }
  const fallback = req.headers[lowerName];
  if (typeof fallback === "string") {
    values.push(fallback);
  } else if (Array.isArray(fallback)) {
    values.push(...fallback);
  }
  return values;
}

function getSingleHeader(
  req: IncomingMessage,
  lowerName: string,
  errorStatus = 401,
): string | null {
  const values = getRawHeaderValues(req, lowerName);
  if (values.length === 0) {
    return null;
  }
  if (values.length > 1) {
    throw new HttpRequestError(
      errorStatus,
      "invalid_header",
      `duplicate ${lowerName} header is not allowed`,
    );
  }
  const value = values[0];
  if (hasControlChars(value)) {
    throw new HttpRequestError(
      errorStatus,
      "invalid_header",
      `${lowerName} header contains forbidden control characters`,
    );
  }
  return value;
}

/**
 * Verifies required `X-Anvil-Caller-*` headers injected by `bench-api` /
 * `internal/swarmbridge`. Accepts `X-Anvil-Caller-Sub` and/or
 * `X-Anvil-Caller-Principal` (matching `^human:[0-9a-f]{64}$`, identical if
 * both are present) and requires a single allowed `X-Anvil-Caller-Role`.
 */
export function verifyCallerHeaders(
  req: IncomingMessage,
  allowedRoles: ReadonlySet<string> = ALLOWED_CALLER_ROLE_SET,
): VerifiedCaller {
  const subRaw = getSingleHeader(req, HEADER_CALLER_SUB, 401);
  const principalRaw = getSingleHeader(req, HEADER_CALLER_PRINCIPAL, 401);
  const roleRaw = getSingleHeader(req, HEADER_CALLER_ROLE, 401);
  const usernameRaw = getSingleHeader(req, HEADER_CALLER_USERNAME, 401);
  const sandboxIdRaw = getSingleHeader(req, HEADER_SANDBOX_ID, 401);

  if (subRaw === null && principalRaw === null) {
    throw new HttpRequestError(
      401,
      "unauthenticated",
      "missing required X-Anvil-Caller-Sub header",
    );
  }
  if (subRaw !== null && principalRaw !== null && subRaw !== principalRaw) {
    throw new HttpRequestError(
      401,
      "caller_identity_mismatch",
      "X-Anvil-Caller-Sub and X-Anvil-Caller-Principal headers do not match",
    );
  }

  const sub = subRaw ?? principalRaw!;
  if (sub.trim() !== sub || !CALLER_SUB_PATTERN.test(sub)) {
    throw new HttpRequestError(
      401,
      "invalid_caller_sub",
      "X-Anvil-Caller-Sub must match ^human:[0-9a-f]{64}$",
    );
  }

  if (roleRaw === null || roleRaw.length === 0) {
    throw new HttpRequestError(
      401,
      "missing_caller_role",
      "missing required X-Anvil-Caller-Role header",
    );
  }
  if (roleRaw.trim() !== roleRaw || !allowedRoles.has(roleRaw)) {
    throw new HttpRequestError(
      403,
      "forbidden_caller_role",
      `caller role "${roleRaw}" is not authorized`,
    );
  }

  let username: string | null = null;
  if (usernameRaw !== null && usernameRaw.length > 0) {
    const len = codePointLength(usernameRaw);
    if (
      usernameRaw.trim() !== usernameRaw ||
      len < 1 ||
      len > CONTRACT_LIMITS.postFromMaxLen
    ) {
      throw new HttpRequestError(
        401,
        "invalid_caller_username",
        "X-Anvil-Caller-Username is malformed",
      );
    }
    username = usernameRaw;
  }

  let sandboxId: string | null = null;
  if (sandboxIdRaw !== null && sandboxIdRaw.length > 0) {
    if (
      sandboxIdRaw === "." ||
      sandboxIdRaw === ".." ||
      !SAFE_SANDBOX_ID_RE.test(sandboxIdRaw)
    ) {
      throw new HttpRequestError(
        401,
        "invalid_sandbox_id",
        "X-Anvil-Sandbox-ID is malformed",
      );
    }
    sandboxId = sandboxIdRaw;
  }

  // `BoardPost.from` is bounded to 64 code points; use verified username when
  // supplied, otherwise derive a deterministic 22-char opaque principal label.
  const postFrom = username ?? `human:${sub.slice(6, 22)}`;

  const viewerId = getSingleHeader(req, "x-anvil-bench-owner", 401) === "true"
    ? "bench"
    : createHash("sha256").update(JSON.stringify([sandboxId, sub])).digest("hex").slice(0, 32);
  return {
    viewerId,
    sub,
    role: roleRaw,
    username,
    sandboxId,
    postFrom,
  };
}

function validateRequestTarget(rawUrl: string): {
  pathname: string;
  query: URLSearchParams;
} {
  if (typeof rawUrl !== "string" || !rawUrl.startsWith("/")) {
    throw new HttpRequestError(
      400,
      "invalid_target",
      "request target must be origin-form starting with '/'",
    );
  }
  if (hasControlChars(rawUrl) || rawUrl.includes("#")) {
    throw new HttpRequestError(
      400,
      "invalid_target",
      "request target contains forbidden characters",
    );
  }

  const qIdx = rawUrl.indexOf("?");
  const rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  const rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : "";

  if (rawPath.includes("//") || rawPath.includes("\\")) {
    throw new HttpRequestError(
      400,
      "invalid_target",
      "request path contains forbidden double slash or backslash",
    );
  }

  for (let i = 0; i < rawPath.length; i += 1) {
    if (rawPath[i] !== "%") {
      continue;
    }
    if (i + 2 >= rawPath.length) {
      throw new HttpRequestError(
        400,
        "invalid_target",
        "malformed percent-encoding in request path",
      );
    }
    const hex = rawPath.slice(i + 1, i + 3);
    if (!/^[0-9A-Fa-f]{2}$/.test(hex)) {
      throw new HttpRequestError(
        400,
        "invalid_target",
        "invalid hex digit in percent-encoding",
      );
    }
    const code = Number.parseInt(hex, 16);
    if (
      code === 0x2e || // '.'
      code === 0x2f || // '/'
      code === 0x5c || // '\\'
      code < 0x20 ||
      code === 0x7f
    ) {
      throw new HttpRequestError(
        400,
        "invalid_target",
        "forbidden percent-encoded traversal or control byte in path",
      );
    }
    i += 2;
  }

  for (const seg of rawPath.split("/")) {
    if (seg === "." || seg === "..") {
      throw new HttpRequestError(
        400,
        "invalid_target",
        "dot traversal segment in request path",
      );
    }
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(rawPath);
  } catch {
    throw new HttpRequestError(
      400,
      "invalid_target",
      "failed to decode request path",
    );
  }

  const query = new URLSearchParams(rawQuery);
  return { pathname: decodedPath, query };
}

function setSecurityHeaders(
  res: ServerResponse,
  cacheControl = "no-store",
): void {
  res.setHeader("Cache-Control", cacheControl);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Security-Policy", "default-src 'none'");
}

function writeJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  isHead = false,
): void {
  const body = JSON.stringify(payload);
  setSecurityHeaders(res);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", Buffer.byteLength(body, "utf8"));
  res.writeHead(status);
  if (isHead) {
    res.end();
    return;
  }
  res.end(body);
}

function writeError(
  res: ServerResponse,
  status: number,
  error: string,
  message: string,
  isHead = false,
): void {
  const payload: HttpErrorPayload = { error, message };
  if (status === 413) {
    res.setHeader("Connection", "close");
  }
  writeJson(res, status, payload, isHead);
}

function parseJsonMediaType(headerVal: string): boolean {
  const semi = headerVal.indexOf(";");
  const media = (semi >= 0 ? headerVal.slice(0, semi) : headerVal)
    .trim()
    .toLowerCase();
  return media === "application/json";
}

async function readJsonBody(
  req: IncomingMessage,
  maxBodyBytes: number,
  options: { required: boolean },
): Promise<Record<string, unknown> | null> {
  const ctValues = getRawHeaderValues(req, "content-type");
  if (ctValues.length > 1) {
    throw new HttpRequestError(
      415,
      "unsupported_media_type",
      "duplicate Content-Type header is not allowed",
    );
  }
  const hasContentType = ctValues.length === 1;
  if (hasContentType && !parseJsonMediaType(ctValues[0])) {
    throw new HttpRequestError(
      415,
      "unsupported_media_type",
      "Content-Type must be application/json",
    );
  }

  const contentLengthRaw = getSingleHeader(req, "content-length", 400);
  if (contentLengthRaw !== null) {
    if (!NON_NEG_INT_RE.test(contentLengthRaw.trim())) {
      throw new HttpRequestError(
        400,
        "invalid_header",
        "invalid Content-Length header",
      );
    }
    const declared = Number.parseInt(contentLengthRaw.trim(), 10);
    if (declared > maxBodyBytes) {
      throw new HttpRequestError(
        413,
        "request_too_large",
        `request body exceeds maximum allowed size (${maxBodyBytes} bytes)`,
      );
    }
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const cleanup = (): void => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
      req.removeListener("close", onClose);
    };
    const finishResolve = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve();
    };
    const finishReject = (err: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk: Buffer | string): void => {
      if (settled) {
        return;
      }
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      totalBytes += buf.length;
      if (totalBytes > maxBodyBytes) {
        req.pause();
        finishReject(
          new HttpRequestError(
            413,
            "request_too_large",
            `request body exceeds maximum allowed size (${maxBodyBytes} bytes)`,
          ),
        );
        return;
      }
      chunks.push(buf);
    };
    const onEnd = (): void => {
      finishResolve();
    };
    const onError = (err: Error): void => {
      finishReject(
        new HttpRequestError(
          400,
          "invalid_body",
          `failed to read request body: ${err.message}`,
        ),
      );
    };
    const onAborted = (): void => {
      finishReject(
        new HttpRequestError(400, "invalid_body", "request aborted"),
      );
    };
    const onClose = (): void => {
      if (!req.complete) {
        finishReject(
          new HttpRequestError(400, "invalid_body", "request aborted"),
        );
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });

  const rawBuf = Buffer.concat(chunks, totalBytes);
  // Strictly decode UTF-8 (fatal: true rejects invalid byte sequences).
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(rawBuf);
  } catch {
    throw new HttpRequestError(
      400,
      "invalid_json",
      "request body must be valid UTF-8",
    );
  }

  if (text.includes("\0")) {
    throw new HttpRequestError(
      400,
      "invalid_json",
      "request body must not contain NUL bytes",
    );
  }

  const trimmed = text.trim();
  if (trimmed.length === 0) {
    if (options.required) {
      throw new HttpRequestError(
        400,
        "invalid_json",
        "JSON request body is required",
      );
    }
    return null;
  }

  if (!hasContentType) {
    throw new HttpRequestError(
      415,
      "unsupported_media_type",
      "Content-Type: application/json header is required",
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new HttpRequestError(
      400,
      "invalid_json",
      `malformed JSON body: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!isPlainObject(parsed)) {
    throw new HttpRequestError(
      400,
      "invalid_json",
      "JSON request body must be a plain object",
    );
  }

  return parsed;
}

function pickAlias<T>(
  obj: Record<string, unknown>,
  keyA: string,
  keyB: string,
): { present: boolean; value: T | undefined } {
  const hasA = Object.prototype.hasOwnProperty.call(obj, keyA);
  const hasB = Object.prototype.hasOwnProperty.call(obj, keyB);
  if (hasA && hasB) {
    throw new HttpRequestError(
      400,
      "invalid_request",
      `conflicting ${keyA} and ${keyB} fields`,
    );
  }
  if (hasA) {
    return { present: true, value: obj[keyA] as T };
  }
  if (hasB) {
    return { present: true, value: obj[keyB] as T };
  }
  return { present: false, value: undefined };
}

function canonicalMemberAction(action: string): string {
  switch (action) {
    case "model":
      return "set_model";
    case "budget":
    case "set_budget":
      return "update_budget";
    default:
      return action;
  }
}

function parseNonNegIntParam(raw: string | null, label: string): number {
  if (raw === null || raw === "") {
    return 0;
  }
  const trimmed = raw.trim();
  if (!NON_NEG_INT_RE.test(trimmed)) {
    throw new HttpRequestError(
      400,
      "invalid_request",
      `${label} must be a non-negative integer`,
    );
  }
  const num = Number(trimmed);
  if (!Number.isSafeInteger(num) || num < 0) {
    throw new HttpRequestError(
      400,
      "invalid_request",
      `${label} must be a safe non-negative integer`,
    );
  }
  return num;
}

function parseBudgetPatch(raw: unknown): Partial<RoleBudget> {
  if (!isPlainObject(raw)) {
    throw new HttpRequestError(
      400,
      "invalid_request",
      "budget must be a JSON object",
    );
  }
  const allowedKeys = new Set([
    ...Object.keys(CHAT_LIMITS),
    "workTools",
    "thinking", "participation", "guestParticipationLimit", "responseLength", "askFollowUps",
    "trigger",
    "instructions",
    "allowedProviders",
    "allowed_providers",
    "maxTokens",
    "max_tokens",
    "onLimit",
    "on_limit",
  ]);
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.has(key)) {
      throw new HttpRequestError(
        400,
        "invalid_request",
        `unknown budget field "${key}"`,
      );
    }
  }
  const patch: Partial<RoleBudget> = {};
  if (raw.instructions !== undefined) {
    if (!validInstructions(raw.instructions)) throw new HttpRequestError(400, "invalid_request", "Use at most 2048 UTF-8 bytes for instructions");
    patch.instructions = raw.instructions;
  }
  if (raw.trigger !== undefined) {
    if (!validTrigger(raw.trigger)) throw new HttpRequestError(400, "invalid_request", "Enter a short description of when to use this agent");
    patch.trigger = raw.trigger;
  }
  if (raw.thinking !== undefined) {
    if (!validThinking(raw.thinking)) throw new HttpRequestError(400, "invalid_request", "Invalid thinking level");
    patch.thinking = raw.thinking;
  }
  for (const key of ["participation", "guestParticipationLimit"] as const) {
    const level = raw[key];
    if (level === undefined) continue;
    if (!validParticipation(level)) throw new HttpRequestError(400, "invalid_request", "Invalid participation level");
    patch[key] = level;
  }
  if (raw.responseLength !== undefined) {
    if (!validResponseLength(raw.responseLength)) throw new HttpRequestError(400, "invalid_request", "Invalid response length");
    patch.responseLength = raw.responseLength;
  }
  if (raw.askFollowUps !== undefined) {
    if (typeof raw.askFollowUps !== "boolean") throw new HttpRequestError(400, "invalid_request", "Invalid follow-up setting");
    patch.askFollowUps = raw.askFollowUps;
  }
  if (raw.workTools !== undefined) {
    if (!validWorkTools(raw.workTools))
      throw new HttpRequestError(400, "invalid_request", "Expected a tool selection");
    patch.workTools = raw.workTools;
  }
  for (const key of Object.keys(CHAT_LIMITS) as (keyof typeof CHAT_LIMITS)[]) {
    const value = raw[key];
    if (value === undefined) continue;
    const [min, max] = CHAT_LIMITS[key];
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
      throw new HttpRequestError(400, "invalid_request", `budget.${key} must be an integer from ${min} to ${max}`);
    }
    patch[key] = value;
  }
  const providers = pickAlias<unknown>(raw, "allowedProviders", "allowed_providers");
  if (providers.present) {
    if (
      !Array.isArray(providers.value) ||
      providers.value.some((p) => typeof p !== "string")
    ) {
      throw new HttpRequestError(
        400,
        "invalid_request",
        "budget.allowedProviders must be an array of strings",
      );
    }
    patch.allowedProviders = [...(providers.value as string[])];
  }
  const maxTokens = pickAlias<unknown>(raw, "maxTokens", "max_tokens");
  if (maxTokens.present) {
    if (
      typeof maxTokens.value !== "number" ||
      !Number.isSafeInteger(maxTokens.value) ||
      maxTokens.value < 0
    ) {
      throw new HttpRequestError(
        400,
        "invalid_request",
        "budget.maxTokens must be a non-negative safe integer",
      );
    }
    patch.maxTokens = maxTokens.value;
  }
  const onLimit = pickAlias<unknown>(raw, "onLimit", "on_limit");
  if (onLimit.present) {
    if (onLimit.value !== "pause" && onLimit.value !== "fallback-local") {
      throw new HttpRequestError(
        400,
        "invalid_request",
        'budget.onLimit must be "pause" or "fallback-local"',
      );
    }
    patch.onLimit = onLimit.value;
  }
  return patch;
}

function serializeSwarmSummary(
  boardId: string,
  board: SwarmBoard,
  policy: PolicyConfig,
): Record<string, unknown> {
  const lastPost = board.posts.at(-1) ?? null;
  const out: Record<string, unknown> = {
    id: boardId,
    boardId,
    goal: board.goal,
    status: board.status,
    members: board.members,
    posts: board.posts,
    postCount: board.posts.length,
    lastSeq: lastPost?.seq ?? 0,
    lastPostAt: lastPost?.at ?? null,
    policy,
  };
  if (board.stateLink !== undefined) {
    out.stateLink = board.stateLink;
  }
  return out;
}

function mapDomainError(err: unknown): HttpRequestError {
  if (err instanceof HttpRequestError) {
    return err;
  }
  if (err instanceof ProjectError) return new HttpRequestError(409, "project_conflict", err.message);
  if (err instanceof SqliteSwarmStoreError) {
    return new HttpRequestError(
      503,
      "storage_unavailable",
      "swarm persistence store unavailable; mutation aborted",
    );
  }
  if (err instanceof ContractValidationError) {
    return new HttpRequestError(400, "invalid_request", err.message);
  }
  if (err instanceof PolicyViolationError) {
    return new HttpRequestError(403, err.code.toLowerCase(), err.message);
  }
  if (err instanceof ReplayError) {
    if (err.code === "BOARD_NOT_FOUND") {
      return new HttpRequestError(404, "not_found", err.message);
    }
    return new HttpRequestError(400, err.code.toLowerCase(), err.message);
  }
  if (err instanceof SwarmStoreError) {
    switch (err.code) {
      case "BOARD_NOT_FOUND":
      case "MEMBER_NOT_FOUND":
      case "ROLE_NOT_FOUND":
        return new HttpRequestError(404, err.code.toLowerCase(), err.message);
      case "BOARD_ALREADY_EXISTS":
      case "MEMBER_ALREADY_EXISTS":
      case "REQUEST_ID_CONFLICT":
      case "MEMBER_ARCHIVED":
      case "BUDGET_EXCEEDED":
        return new HttpRequestError(409, err.code.toLowerCase(), err.message);
      default:
        return new HttpRequestError(400, err.code.toLowerCase(), err.message);
    }
  }
  return new HttpRequestError(
    500,
    "internal_error",
    err instanceof Error ? err.message : "internal server error",
  );
}

function wantsJsonReplay(query: URLSearchParams, acceptHeader: string | null): boolean {
  const fmt = (query.get("format") ?? "").trim().toLowerCase();
  if (fmt === "json") {
    return true;
  }
  if (fmt === "ndjson" || fmt === "jsonl") {
    return false;
  }
  if (!acceptHeader) {
    return false;
  }
  const lower = acceptHeader.toLowerCase();
  if (lower.includes("application/x-ndjson") || lower.includes("*/*")) {
    return false;
  }
  return lower.includes("application/json");
}

function safeDownloadFilenameId(boardId: string): string {
  return boardId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64) || "swarm";
}

export class SwarmHttpServer {
  readonly #store: SwarmStore;
  readonly #sqliteStore: SqliteSwarmStore | null;
  readonly #socketPath: string | null;
  readonly #socketMode: number;
  readonly #tcpHost: string | null;
  readonly #tcpPort: number | null;
  readonly #maxBodyBytes: number;
  readonly #sseKeepaliveMs: number;
  readonly #projects?: ReturnType<typeof createProjects>;
  readonly #agentChat: boolean;
  readonly #requireBridgePeer: boolean;
  readonly #verifiedPeers = new WeakMap<IncomingMessage["socket"], Promise<boolean>>();
  #bridgeGroup?: number;
  readonly #allowedCallerRoles: ReadonlySet<string>;

  #unixServer: Server | null = null;
  #tcpServer: Server | null = null;
  #ownedSocketPath: string | null = null;
  #boundTcpAddress: { host: string; port: number } | null = null;
  #sseClients = new Set<ActiveSseClient>();
  #responders = new Map<string, Set<string>>();
  #unsubscribeStore: (() => void) | null = null;
  #started = false;

  constructor(options: SwarmHttpServerOptions) {
    if (!options || !(options.store instanceof SwarmStore)) {
      throw new SwarmHttpServerError(
        "INVALID_CONFIG",
        "SwarmHttpServer requires a SwarmStore instance",
      );
    }
    this.#store = options.store;
    this.#sqliteStore = options.sqliteStore ?? null;

    if (options.tcpHost !== undefined && options.tcpHost !== "127.0.0.1") {
      throw new SwarmHttpServerError(
        "NON_LOOPBACK_BIND",
        `Refusing non-loopback TCP bind host "${options.tcpHost}"; only "127.0.0.1" is permitted`,
      );
    }
    if (options.tcpPort !== undefined) {
      if (
        !Number.isSafeInteger(options.tcpPort) ||
        options.tcpPort < 0 ||
        options.tcpPort > 65535
      ) {
        throw new SwarmHttpServerError(
          "INVALID_CONFIG",
          `tcpPort must be an integer in 0..65535 (received ${String(options.tcpPort)})`,
        );
      }
    }

    const hasTcp = options.tcpPort !== undefined;
    const socketPath =
      options.socketPath === undefined
        ? hasTcp
          ? null
          : DEFAULT_SWARM_SOCKET_PATH
        : options.socketPath;

    if (socketPath === null && !hasTcp) {
      throw new SwarmHttpServerError(
        "INVALID_CONFIG",
        "At least one listener (socketPath or tcpPort) must be configured",
      );
    }

    const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
      throw new SwarmHttpServerError(
        "INVALID_CONFIG",
        `maxBodyBytes must be a positive safe integer (received ${String(maxBodyBytes)})`,
      );
    }
    const sseKeepaliveMs = options.sseKeepaliveMs ?? DEFAULT_SSE_KEEPALIVE_MS;
    if (!Number.isSafeInteger(sseKeepaliveMs) || sseKeepaliveMs < 10) {
      throw new SwarmHttpServerError(
        "INVALID_CONFIG",
        `sseKeepaliveMs must be a safe integer >= 10 (received ${String(sseKeepaliveMs)})`,
      );
    }

    this.#socketPath = socketPath;
    this.#socketMode = options.socketMode ?? DEFAULT_SWARM_SOCKET_MODE;
    this.#tcpHost = hasTcp ? (options.tcpHost ?? "127.0.0.1") : null;
    this.#tcpPort = hasTcp ? options.tcpPort! : null;
    this.#maxBodyBytes = maxBodyBytes;
    this.#sseKeepaliveMs = sseKeepaliveMs;
    this.#projects = options.projects;
    this.#agentChat = options.agentChat ?? false;
    this.#requireBridgePeer = options.requireBridgePeer ?? false;
    if (this.#requireBridgePeer && (hasTcp || !socketPath)) {
      throw new SwarmHttpServerError("INVALID_CONFIG", "Managed chat requires a Unix socket only");
    }
    this.#allowedCallerRoles = options.allowedCallerRoles
      ? new Set(options.allowedCallerRoles)
      : ALLOWED_CALLER_ROLE_SET;
  }

  get activeSseClients(): number {
    return this.#sseClients.size;
  }

  get addresses(): SwarmServerAddresses {
    return {
      socketPath: this.#ownedSocketPath,
      tcpAddress: this.#boundTcpAddress ? { ...this.#boundTcpAddress } : null,
    };
  }

  async start(): Promise<SwarmServerAddresses> {
    if (this.#started) {
      throw new SwarmHttpServerError(
        "ALREADY_STARTED",
        "SwarmHttpServer is already started",
      );
    }
    this.#started = true;

    try {
      this.#unsubscribeStore = this.#store.subscribe((event) => {
        this.#broadcastStoreEvent(event);
      });

      if (this.#socketPath !== null) {
        await prepareUnixSocketPath(this.#socketPath);
        const srv = createHttpServer((req, res) => {
          void this.#handleRequest(req, res);
        });
        await new Promise<void>((resolve, reject) => {
          srv.once("error", reject);
          srv.listen(this.#socketPath!, () => {
            srv.removeListener("error", reject);
            resolve();
          });
        });
        const st = tryLstat(this.#socketPath);
        if (st === null || st.isSymbolicLink() || !st.isSocket()) {
          srv.close();
          throw new SwarmHttpServerError(
            "UNSAFE_SOCKET_PATH",
            `Bound socket "${this.#socketPath}" failed post-bind verification`,
          );
        }
        // The setgid socket directory belongs to the dedicated bench-api group.
        this.#bridgeGroup = st.gid;
        chmodSync(this.#socketPath, this.#socketMode);
        this.#unixServer = srv;
        this.#ownedSocketPath = this.#socketPath;
      }

      if (this.#tcpPort !== null && this.#tcpHost !== null) {
        const srv = createHttpServer((req, res) => {
          void this.#handleRequest(req, res);
        });
        await new Promise<void>((resolve, reject) => {
          srv.once("error", reject);
          srv.listen(this.#tcpPort!, this.#tcpHost!, () => {
            srv.removeListener("error", reject);
            resolve();
          });
        });
        const addr = srv.address() as AddressInfo;
        this.#tcpServer = srv;
        this.#boundTcpAddress = { host: addr.address, port: addr.port };
      }

      return this.addresses;
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  async close(): Promise<void> {
    if (this.#unsubscribeStore !== null) {
      this.#unsubscribeStore();
      this.#unsubscribeStore = null;
    }

    // Close all active SSE streams promptly so servers shut down cleanly.
    for (const client of [...this.#sseClients]) {
      client.close();
    }
    this.#sseClients.clear();

    const closeServer = (srv: Server | null): Promise<void> => {
      if (!srv) {
        return Promise.resolve();
      }
      return new Promise<void>((resolve) => {
        srv.close(() => resolve());
        if (typeof srv.closeAllConnections === "function") {
          srv.closeAllConnections();
        }
      });
    };

    const unixSrv = this.#unixServer;
    const tcpSrv = this.#tcpServer;
    const ownedSocket = this.#ownedSocketPath;
    this.#unixServer = null;
    this.#tcpServer = null;
    this.#ownedSocketPath = null;
    this.#boundTcpAddress = null;
    this.#started = false;

    await Promise.all([closeServer(unixSrv), closeServer(tcpSrv)]);

    if (ownedSocket !== null) {
      try {
        const st = tryLstat(ownedSocket);
        if (st !== null && !st.isSymbolicLink() && st.isSocket()) {
          unlinkSync(ownedSocket);
        }
      } catch {
        // Best-effort unlink of owned socket on shutdown.
      }
    }
  }

  setAgentActivity(boardId: string, name: string, replying: boolean): void {
    const active = this.#responders.get(boardId) ?? new Set<string>();
    if (replying) active.add(name);
    else active.delete(name);
    if (active.size) this.#responders.set(boardId, active);
    else this.#responders.delete(boardId);
    this.#broadcastStoreEvent({ type: "agent.activity", boardId });
  }

  #activityEvent(boardId: string): string {
    const responders = Array.from(this.#responders.get(boardId) ?? []);
    return `event: agent.activity\ndata: ${JSON.stringify({ responders })}\n\n`;
  }

  #broadcastStoreEvent(event: SwarmStoreEvent | { type: "agent.activity" | "project.changed"; boardId: string }): void {
    if (this.#sseClients.size === 0) {
      return;
    }
    for (const client of [...this.#sseClients]) {
      if (client.closed) {
        continue;
      }
      if (event.type !== "policy.updated" && (!("boardId" in event) || event.boardId !== client.boardId)) {
        continue;
      }
      try {
        switch (event.type) {
          case "policy.updated":
            client.res.write(`event: policy.updated\ndata: ${JSON.stringify({ policy: event.policy })}\n\n`);
            break;
          case "project.changed":
            client.res.write("event: project.changed\ndata: {}\n\n");
            break;
          case "agent.activity":
            client.res.write(this.#activityEvent(event.boardId));
            break;
          case "board.post":
            if (event.post.seq > client.lastSentSeq) {
              client.lastSentSeq = event.post.seq;
              client.res.write(
                `id: ${event.post.seq}\nevent: board.post\ndata: ${JSON.stringify(event.post)}\n\n`,
              );
            }
            break;
          case "member.updated":
            client.res.write(
              `event: member.update\ndata: ${JSON.stringify({ boardId: event.boardId, member: event.member })}\n\n`,
            );
            break;
          case "member.budget_limit":
            client.res.write(
              `event: member.budget\ndata: ${JSON.stringify({
                boardId: event.boardId,
                member: event.member,
                effectiveLimit: event.effectiveLimit,
                action: event.action,
                post: event.alertPost,
              })}\n\n`,
            );
            break;
          case "board.updated":
            client.res.write(
              `event: swarm.status\ndata: ${JSON.stringify({
                boardId: event.boardId,
                status: event.board.status,
                goal: event.board.goal,
              })}\n\n`,
            );
            break;
          case "board.deleted":
            client.res.write(
              `event: board.deleted\ndata: ${JSON.stringify({ boardId: event.boardId })}\n\n`,
            );
            client.close();
            break;
        }
      } catch {
        client.close();
      }
    }
  }

  // Node has no SO_PEERCRED binding. Pass a duplicate of the connected UDS
  // to the guest's isolated Python interpreter once per HTTP connection.
  #isBridgePeer(socket: IncomingMessage["socket"]): Promise<boolean> {
    const cached = this.#verifiedPeers.get(socket);
    if (cached) return cached;
    const result = new Promise<boolean>((resolve) => {
      const child = spawn("/usr/bin/python3", ["-I", "-S", "-c", `
import os, socket, struct, sys
peer = socket.socket(fileno=3)
_, uid, gid = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
sys.exit(0 if uid not in (os.getuid(), 65534) and gid not in (os.getgid(), 65534) and gid == int(sys.argv[1]) else 1)
`, String(this.#bridgeGroup)], {
        stdio: ["ignore", "ignore", "ignore", socket], env: {}, timeout: 2000,
      });
      child.once("error", () => resolve(false));
      child.once("exit", code => resolve(code === 0));
    });
    this.#verifiedPeers.set(socket, result);
    return result;
  }

  async #handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? "GET").toUpperCase();
    const isHead = method === "HEAD";

    try {
      const { pathname, query } = validateRequestTarget(req.url ?? "/");
      const limited = getSingleHeader(req,"x-anvil-channel-only",403);
      if (limited && (!this.#agentChat || !SAFE_SEGMENT_RE.test(limited) ||
        pathname.split("/")[DEFAULT_SWARM_API_PREFIX.split("/").length] !== limited)) {
        return writeError(res,403,"forbidden","Channel access required");
      }

      // Unauthenticated local health probe on UDS or loopback 127.0.0.1.
      if (pathname === HEALTHZ_PATH) {
        if (method !== "GET" && method !== "HEAD") {
          writeError(res, 405, "method_not_allowed", "healthz requires GET", isHead);
          return;
        }
        if (this.#sqliteStore !== null) {
          this.#sqliteStore.assertHealthy();
        }
        writeJson(res, 200, { status: "ok", service: "anvil.swarm" }, isHead);
        return;
      }

      if (this.#requireBridgePeer && !(await this.#isBridgePeer(req.socket))) {
        return writeError(res, 403, "forbidden", "Bench API connection required");
      }

      // Every API route strictly requires verified X-Anvil-Caller-* headers.
      const caller = verifyCallerHeaders(req, this.#allowedCallerRoles);

      if (pathname === DEFAULT_SWARM_API_PREFIX) {
        if (method === "GET" && query.has("directory")) {
          if (caller.viewerId !== "bench" || !this.#projects) return writeError(res, 403, "forbidden", "Bench owner required");
          return writeJson(res, 200, this.#projects.browse(query.get("directory")));
        }
        await this.#handleSwarmsCollection(req, res, method, isHead, caller);
        return;
      }

      if (!pathname.startsWith(`${DEFAULT_SWARM_API_PREFIX}/`)) {
        writeError(res, 404, "not_found", "unknown anvil.swarm route", isHead);
        return;
      }

      const rel = pathname.slice(DEFAULT_SWARM_API_PREFIX.length + 1);
      if (rel.length === 0 || rel.endsWith("/")) {
        writeError(res, 404, "not_found", "missing swarm identifier", isHead);
        return;
      }

      const segments = rel.split("/");
      const swarmId = segments[0];
      if (!SAFE_SEGMENT_RE.test(swarmId)) {
        writeError(res, 400, "invalid_swarm_id", "invalid swarm identifier", isHead);
        return;
      }
      const rest = segments.slice(1);
      for (const seg of rest) {
        if (!SAFE_SEGMENT_RE.test(seg)) {
          writeError(res, 400, "invalid_path", "invalid swarm subpath segment", isHead);
          return;
        }
      }

      // /api/v1/swarms/{id}
      if (rest.length === 0) {
        await this.#handleSingleSwarm(req, res, method, isHead, swarmId, caller);
        return;
      }

      // /api/v1/swarms/{id}/board/events OR /api/v1/swarms/{id}/events (SSE)
      if (
        (rest.length === 2 && rest[0] === "board" && rest[1] === "events") ||
        (rest.length === 1 && rest[0] === "events")
      ) {
        if (method !== "GET") {
          writeError(res, 405, "method_not_allowed", "events requires GET", isHead);
          return;
        }
        this.#handleBoardEvents(req, res, swarmId, query);
        return;
      }

      if (rest.length === 1 && rest[0] === "project" && this.#projects) {
        if (!this.#store.getBoardSummary(swarmId)) return writeError(res, 404, "not_found", "Unknown channel");
        if (method === "GET") {
          const file=query.get("file");
          try { return writeJson(res,200,file ? this.#projects.download(swarmId,file) : this.#projects.view(swarmId)); }
          catch(error){if(error instanceof ChannelFileError)return writeError(res,404,"not_found",error.message); throw error;}
        }
        if (method !== "POST") return writeError(res, 405, "method_not_allowed", "Expected GET or POST");
        if (caller.viewerId !== "bench") return writeError(res, 403, "forbidden", "Channel owner required");
        const body = await readJsonBody(req, Math.min(this.#maxBodyBytes,512*1024), { required: true });
        try {
          if (body?.action === "question-options")
            return writeJson(res, 200, await this.#projects.questionOptions(swarmId, body));
          if (body?.action === "reply-questions") {
            const answer = this.#projects.chatAnswers(swarmId, body);
            const post = this.#postAsCaller(req, swarmId, caller, "message", answer, "chat:" + body.source + ":owner:answers");
            return writeJson(res, 200, post);
          }
          const next = this.#projects.change(swarmId, body!);
          this.#broadcastStoreEvent({ type: "project.changed", boardId: swarmId });
          return writeJson(res, 200, next);
        } catch (error) {
          if (error instanceof ChannelFileError) return writeError(res, 409, "project_conflict", error.message);
          throw error;
        }
      }

      // /api/v1/swarms/{id}/board/posts
      if (rest.length === 2 && rest[0] === "board" && rest[1] === "posts") {
        await this.#handleBoardPosts(req, res, method, isHead, swarmId, query, caller);
        return;
      }

      // /api/v1/swarms/{id}/members
      if (rest.length === 1 && rest[0] === "members") {
        await this.#handleMembersCollection(req, res, method, isHead, swarmId, query, caller);
        return;
      }

      // /api/v1/swarms/{id}/members/{memberName}[/{action}]
      if (rest.length >= 2 && rest[0] === "members") {
        if (rest.length > 3) {
          writeError(res, 404, "not_found", "unknown swarm member route", isHead);
          return;
        }
        const memberName = rest[1];
        if (!SAFE_MEMBER_NAME_RE.test(memberName)) {
          writeError(res, 400, "invalid_member_name", "invalid swarm member name", isHead);
          return;
        }
        const action = rest.length === 3 ? rest[2] : null;
        if (action !== null && !ALLOWED_MEMBER_ACTIONS.has(action)) {
          writeError(res, 400, "invalid_member_action", "unsupported member control action", isHead);
          return;
        }
        await this.#handleSingleMember(req, res, method, isHead, swarmId, memberName, action, caller);
        return;
      }

      // /api/v1/swarms/{id}/replay
      if (rest.length === 1 && rest[0] === "replay") {
        if (method !== "GET" && method !== "HEAD") {
          writeError(res, 405, "method_not_allowed", "replay export requires GET", isHead);
          return;
        }
        this.#handleReplayExport(req, res, isHead, swarmId, query);
        return;
      }

      // /api/v1/swarms/{id}/policy
      if (rest.length === 1 && rest[0] === "policy") {
        if (this.#agentChat && (method === "PATCH" || method === "PUT") && caller.viewerId !== "bench")
          return writeError(res, 403, "forbidden", "Bench owner required");
        await this.#handleSwarmPolicy(req, res, method, isHead, swarmId);
        return;
      }

      // /api/v1/swarms/{id}/roles
      if (rest.length === 1 && rest[0] === "roles") {
        await this.#handleSwarmRoles(req, res, method, isHead, swarmId);
        return;
      }

      writeError(res, 404, "not_found", "unknown anvil.swarm route", isHead);
    } catch (err) {
      if (res.destroyed) {
        return;
      }
      const mapped = mapDomainError(err);
      if (!res.headersSent) {
        writeError(
          res,
          mapped.status,
          mapped.errorCode,
          mapped.message,
          isHead,
        );
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  }

  async #handleSwarmsCollection(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    caller: VerifiedCaller,
  ): Promise<void> {
    if (method === "GET" || method === "HEAD") {
      const policy = this.#store.getPolicy();
      const swarms = this.#store
        .listBoards()
        .map(({ boardId, board }) => serializeSwarmSummary(boardId, board, policy));
      writeJson(res, 200, { swarms, policy, agentChat: this.#agentChat, channelProjects: !!this.#projects, workTools: this.#projects?.catalog, viewerId: caller.viewerId }, isHead);
      return;
    }

    if (method === "POST") {
      const body = (await readJsonBody(req, this.#maxBodyBytes, {
        required: true,
      }))!;
      if (body.action === "mkdir") {
        if (caller.viewerId !== "bench" || !this.#projects) return writeError(res, 403, "forbidden", "Bench owner required");
        return writeJson(res, 201, this.#projects.browse(body.directory, body.name ?? null));
      }
      const idVal =
        typeof body.id === "string"
          ? body.id
          : typeof body.boardId === "string"
            ? body.boardId
            : typeof body.swarm_id === "string"
              ? body.swarm_id
              : "";
      if (!SAFE_SEGMENT_RE.test(idVal)) {
        throw new HttpRequestError(
          400,
          "invalid_swarm_id",
          "valid id / boardId is required",
        );
      }
      if (this.#agentChat && (caller.viewerId !== "bench" || body.members !== undefined || body.posts !== undefined)) {
        throw new HttpRequestError(403, "forbidden", "Only the bench owner can create an empty channel");
      }
      const hasDirectory = body.folder !== undefined || body.parentDirectory !== undefined;
      if (hasDirectory) {
        if (!this.#projects || caller.viewerId !== "bench")
          throw new HttpRequestError(403, "forbidden", "Bench owner with projects required");
        if (body.folder !== undefined && (body.parentDirectory !== undefined || !validChannelFolder(body.folder)))
          throw new HttpRequestError(400, "invalid_folder", "Choose one valid channel folder.");
      }
      this.#store.createBoard({
        boardId: idVal,
        goal: typeof body.goal === "string" ? body.goal : undefined,
        status:
          typeof body.status === "string"
            ? (body.status as SwarmStatus)
            : undefined,
        members: Array.isArray(body.members)
          ? (body.members as SwarmMember[])
          : undefined,
        posts: Array.isArray(body.posts)
          ? (body.posts as BoardPost[])
          : undefined,
        stateLink:
          body.stateLink !== undefined
            ? (body.stateLink as SwarmBoard["stateLink"])
            : undefined,
        meteredOptIn: body.meteredOptIn === true || body.metered_opt_in === true,
      });
      try {
        if (hasDirectory) {
          this.#projects!.change(idVal, { action: "directory", parentDirectory: body.parentDirectory, folder: body.folder });
        }
        if (this.#agentChat) this.#joinChannel(idVal, caller);
      } catch (error) {
        this.#store.deleteBoard(idVal);
        throw error;
      }
      writeJson(
        res,
        201,
        serializeSwarmSummary(idVal, this.#store.getBoard(idVal)!, this.#store.getPolicy()),
      );
      return;
    }

    writeError(
      res,
      405,
      "method_not_allowed",
      "swarms collection supports GET or POST",
      isHead,
    );
  }

  async #handleSingleSwarm(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    swarmId: string,
    caller: VerifiedCaller,
  ): Promise<void> {
    if (method === "GET" || method === "HEAD") {
      const board = this.#store.getBoard(swarmId);
      if (!board) {
        writeError(res, 404, "not_found", `swarm "${swarmId}" not found`, isHead);
        return;
      }
      const roster = this.#agentChat ? channelRoster(board.members) : "";
      writeJson(
        res,
        200,
        {...serializeSwarmSummary(swarmId, board, this.#store.getPolicy()),
          toolSizes: this.#projects?.toolSizes,
          promptLayers: this.#agentChat ? Object.fromEntries(board.members.flatMap(member => {
            if (member.archived || (member.owner?.id ?? "bench") !== caller.viewerId) return [];
            const role = this.#store.getRole(member.roleId);
            return role ? [[member.name, describePrompt(member, role.instructions, roster)]] : [];
          })) : undefined,
          viewerId:caller.viewerId,agentChat:this.#agentChat,channelProjects:!!this.#projects, workTools:this.#projects?.catalog},
        isHead,
      );
      return;
    }

    if (method === "PATCH") {
      const body = (await readJsonBody(req, this.#maxBodyBytes, {
        required: true,
      }))!;
      const updated = this.#store.updateBoard(swarmId, {
        goal: body.goal !== undefined ? (body.goal as string) : undefined,
        status:
          body.status !== undefined ? (body.status as SwarmStatus) : undefined,
        stateLink:
          body.stateLink !== undefined
            ? (body.stateLink as SwarmBoard["stateLink"] | null)
            : undefined,
      });
      writeJson(
        res,
        200,
        serializeSwarmSummary(swarmId, updated, this.#store.getPolicy()),
      );
      return;
    }

    if (method === "DELETE") {
      const deleted = this.#store.deleteBoard(swarmId);
      if (!deleted) {
        writeError(res, 404, "not_found", `swarm "${swarmId}" not found`);
        return;
      }
      writeJson(res, 200, { deleted: true, id: swarmId });
      return;
    }

    writeError(
      res,
      405,
      "method_not_allowed",
      "swarm resource supports GET, PATCH, or DELETE",
      isHead,
    );
  }

  #postAsCaller(req: IncomingMessage, swarmId: string, caller: VerifiedCaller, kind: BoardPostKind, body: string, requestId: string) {
    this.#reconcileParticipants(req, swarmId);
    return ownerMessage.run(caller.viewerId === "bench", () => this.#store.postMessage({
      boardId: swarmId,
      from: this.#agentChat && this.#store.getMember(swarmId, caller.postFrom)
        ? "human:" + caller.postFrom : caller.postFrom,
      kind, body, requestId,
    }));
  }

  async #handleBoardPosts(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    swarmId: string,
    query: URLSearchParams,
    caller: VerifiedCaller,
  ): Promise<void> {
    if (method === "GET" || method === "HEAD") {
      const sinceRaw = query.get("since") ?? query.get("sinceSeq");
      const sinceSeq = parseNonNegIntParam(sinceRaw, "since");
      const limitRaw = query.get("limit");
      const limit =
        limitRaw !== null ? parseNonNegIntParam(limitRaw, "limit") : undefined;
      const posts = this.#store.getPosts(swarmId, { sinceSeq, limit });
      writeJson(res, 200, { boardId: swarmId, posts }, isHead);
      return;
    }

    if (method === "POST") {
      const body = (await readJsonBody(req, this.#maxBodyBytes, {
        required: true,
      }))!;
      const allowedKeys = new Set(["body", "kind", "request_id", "requestId"]);
      for (const key of Object.keys(body)) {
        if (!allowedKeys.has(key)) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            `unknown board post field "${key}"`,
          );
        }
      }

      if (typeof body.body !== "string") {
        throw new HttpRequestError(400, "invalid_request", "body must be a string");
      }

      const reqIdAlias = pickAlias<unknown>(body, "request_id", "requestId");
      const headerIdemKey = getSingleHeader(req, "idempotency-key", 400);
      let requestId: string | null = null;
      if (reqIdAlias.present) {
        if (typeof reqIdAlias.value !== "string" || reqIdAlias.value.trim() !== reqIdAlias.value || reqIdAlias.value.length === 0) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "request_id must be a non-empty string",
          );
        }
        requestId = reqIdAlias.value;
      } else if (headerIdemKey !== null && headerIdemKey.trim().length > 0) {
        requestId = headerIdemKey.trim();
      } else {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "request_id is required",
        );
      }

      if (
        headerIdemKey !== null &&
        headerIdemKey.trim().length > 0 &&
        headerIdemKey.trim() !== requestId
      ) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "Idempotency-Key header does not match request_id",
        );
      }

      if (this.#agentChat && requestId.startsWith("chat:")) {
        throw new HttpRequestError(400, "invalid_request", "Reserved agent message identifier");
      }
      let kind: BoardPostKind = "message";
      if (body.kind !== undefined) {
        if (typeof body.kind !== "string" || !ALLOWED_POST_KINDS.has(body.kind)) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            `invalid post kind "${String(body.kind)}"`,
          );
        }
        kind = body.kind as BoardPostKind;
      }

      const prevLastSeq = this.#store.getBoardSummary(swarmId)?.lastSeq ?? 0;
      const post = this.#postAsCaller(req, swarmId, caller, kind, body.body, requestId);
      const isReplay = post.seq <= prevLastSeq;
      writeJson(res, isReplay ? 200 : 201, post);
      return;
    }

    writeError(
      res,
      405,
      "method_not_allowed",
      "board/posts requires GET or POST",
      isHead,
    );
  }

  #handleBoardEvents(
    req: IncomingMessage,
    res: ServerResponse,
    swarmId: string,
    query: URLSearchParams,
  ): void {
    const board = this.#store.getBoard(swarmId);
    if (!board) {
      writeError(res, 404, "not_found", `swarm "${swarmId}" not found`);
      return;
    }

    const lastEventIdRaw = getSingleHeader(req, "last-event-id", 400);
    const lastEventIdSeq = parseNonNegIntParam(lastEventIdRaw, "Last-Event-ID");
    const sinceQuerySeq = parseNonNegIntParam(
      query.get("since") ?? query.get("sinceSeq"),
      "since",
    );
    const resumeFromSeq = Math.max(lastEventIdSeq, sinceQuerySeq);

    setSecurityHeaders(res, "no-cache, no-store");
    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.writeHead(200);
    if (typeof res.flushHeaders === "function") {
      res.flushHeaders();
    }

    const maxSeq = board.posts.at(-1)?.seq ?? 0;
    let lastSentSeq = resumeFromSeq;

    if (resumeFromSeq === 0 || resumeFromSeq > maxSeq) {
      const policy = this.#store.getPolicy();
      const snapshotPayload = {
        boardId: swarmId,
        goal: board.goal,
        status: board.status,
        policy,
        members: board.members,
        posts: board.posts,
      };
      const idLine = maxSeq > 0 ? `id: ${maxSeq}\n` : "";
      res.write(`${idLine}event: board.snapshot\ndata: ${JSON.stringify(snapshotPayload)}\n\n`);
      lastSentSeq = maxSeq;
    } else {
      const missed = this.#store.getPosts(swarmId, { sinceSeq: resumeFromSeq });
      for (const post of missed) {
        res.write(
          `id: ${post.seq}\nevent: board.post\ndata: ${JSON.stringify(post)}\n\n`,
        );
        lastSentSeq = post.seq;
      }
      if (this.#agentChat)
        res.write(`event: policy.updated\ndata: ${JSON.stringify({ policy: this.#store.getPolicy() })}\n\n`);
    }

    if (this.#agentChat) res.write(this.#activityEvent(swarmId));
    const client: ActiveSseClient = {
      boardId: swarmId,
      res,
      lastSentSeq,
      closed: false,
      keepaliveTimer: setInterval(() => {
        if (client.closed) {
          return;
        }
        try {
          res.write(": keepalive\n\n");
        } catch {
          client.close();
        }
      }, this.#sseKeepaliveMs),
      close: () => {
        if (client.closed) {
          return;
        }
        client.closed = true;
        clearInterval(client.keepaliveTimer);
        this.#sseClients.delete(client);
        try {
          if (!res.writableEnded) {
            res.end();
          }
        } catch {
          // Ignore errors closing already-broken socket.
        }
      },
    };
    client.keepaliveTimer.unref();

    this.#sseClients.add(client);
    req.once("close", () => client.close());
    res.once("close", () => client.close());
    res.once("error", () => client.close());
  }

  #reconcileParticipants(req: IncomingMessage, boardId: string): void {
    if (!this.#agentChat) return;
    const roster = getSingleHeader(req, "x-anvil-channel-participants", 403);
    if (roster === null && !this.#requireBridgePeer) return; // Private embedded servers have no invitation authority.
    if (!roster || !/^bench(?:,[0-9a-f]{32})*$/.test(roster)) {
      throw new HttpRequestError(403, "invalid_header", "Invalid channel roster");
    }
    const allowed = new Set(roster.split(","));
    for (const member of this.#store.listMembers(boardId, { includeArchived: false })) {
      if (member.owner && !allowed.has(member.owner.id)) {
        this.#store.archiveMember({ boardId, memberName: member.name });
      }
    }
  }

  #joinChannel(boardId: string, caller: VerifiedCaller): SwarmMember {
    const shared = this.#store.getMember(boardId, "coordinator") ??
      this.#store.hireMember({ boardId, roleId: "coordinator", name: "coordinator" });
    if (caller.viewerId === "bench") return shared;
    const existing = this.#store.listMembers(boardId).find(
      (member) => member.roleId === "coordinator" && member.owner?.id === caller.viewerId,
    );
    if (existing) return existing.archived
      ? this.#store.restoreMember({ boardId, memberName: existing.name }) : existing;
    const slug = caller.postFrom.toLowerCase().replace(/[^a-z0-9_-]/g, "-").slice(0, 18);
    let name = "coord-" + slug;
    if (this.#store.getMember(boardId, name)) name += "-" + caller.viewerId.slice(0, 6);
    return this.#store.hireMember({
      boardId, name, roleId: "coordinator",
      owner: { id: caller.viewerId, username: caller.postFrom },
    });
  }

  async #handleMembersCollection(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    swarmId: string,
    query: URLSearchParams,
    caller: VerifiedCaller,
  ): Promise<void> {
    if (method === "GET" || method === "HEAD") {
      const includeArchived = query.get("includeArchived") !== "false";
      const members = this.#store.listMembers(swarmId, { includeArchived });
      writeJson(res, 200, { boardId: swarmId, members }, isHead);
      return;
    }

    if (method === "POST") {
      const body = (await readJsonBody(req, this.#maxBodyBytes, {
        required: true,
      }))!;
      if (this.#agentChat && body.action === "set_owner_budgets") {
        if (caller.viewerId !== "bench") return writeError(res, 403, "forbidden", "Bench owner required");
        if (typeof body.enabled !== "boolean" || Object.keys(body).length !== 2)
          return writeError(res, 400, "invalid_request", "Expected only action and a boolean enabled");
        if (!this.#store.getBoardSummary(swarmId)) return writeError(res, 404, "not_found", "Unknown channel");
        const policy = this.#store.updatePolicy({ ownerTokenBudgetsEnabled: body.enabled });
        writeJson(res, 200, { policy });
        return;
      }
      if (this.#agentChat && body.action === "join" && Object.keys(body).length === 1) {
        this.#reconcileParticipants(req, swarmId);
        const member = this.#joinChannel(swarmId, caller);
        writeJson(res, 200, { member, members: this.#store.listMembers(swarmId) });
        return;
      }
      await this.#executeMemberMutation(res, swarmId, null, null, body, caller);
      return;
    }

    writeError(
      res,
      405,
      "method_not_allowed",
      "members endpoint requires GET or POST",
      isHead,
    );
  }

  async #handleSingleMember(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    swarmId: string,
    memberName: string,
    urlAction: string | null,
    caller: VerifiedCaller,
  ): Promise<void> {
    if (urlAction === null && (method === "GET" || method === "HEAD")) {
      const member = this.#store.getMember(swarmId, memberName);
      if (!member) {
        writeError(
          res,
          404,
          "not_found",
          `member "${memberName}" not found on swarm "${swarmId}"`,
          isHead,
        );
        return;
      }
      writeJson(res, 200, { boardId: swarmId, member }, isHead);
      return;
    }

    if (method === "POST" || method === "PATCH") {
      const body =
        (await readJsonBody(req, this.#maxBodyBytes, {
          required: urlAction === null,
        })) ?? {};
      await this.#executeMemberMutation(res, swarmId, memberName, urlAction, body, caller);
      return;
    }

    writeError(
      res,
      405,
      "method_not_allowed",
      "member action requires POST or PATCH",
      isHead,
    );
  }

  async #executeMemberMutation(
    res: ServerResponse,
    swarmId: string,
    urlMemberName: string | null,
    urlAction: string | null,
    body: Record<string, unknown>,
    caller: VerifiedCaller,
  ): Promise<void> {
    const allowedKeys = new Set([
      "action",
      "name",
      "member",
      "memberName",
      "roleId",
      "role_id",
      "roleSpec",
      "specialty",
      "workspaceMode",
      "workspace_mode",
      "worktreePath",
      "worktree_path",
      "conversation",
      "model",
      "budget",
      "meteredOptIn",
      "metered_opt_in",
      "force",
      "request_id",
      "requestId",
    ]);
    for (const key of Object.keys(body)) {
      if (!allowedKeys.has(key)) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          `unknown member control field "${key}"`,
        );
      }
    }

    let bodyAction: string | null = null;
    if (body.action !== undefined) {
      if (typeof body.action !== "string" || !ALLOWED_MEMBER_ACTIONS.has(body.action)) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "unsupported or invalid member control action",
        );
      }
      bodyAction = canonicalMemberAction(body.action);
    }

    let action: string;
    if (urlAction !== null) {
      const wantAction = canonicalMemberAction(urlAction);
      if (bodyAction !== null && bodyAction !== wantAction) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "body action does not match URL action",
        );
      }
      action = wantAction;
    } else {
      if (bodyAction === null) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "action is required for member mutations",
        );
      }
      action = bodyAction;
    }

    const nameCandidates: string[] = [];
    for (const key of ["name", "member", "memberName"]) {
      if (Object.prototype.hasOwnProperty.call(body, key)) {
        const val = body[key];
        if (typeof val !== "string" || !SAFE_MEMBER_NAME_RE.test(val)) {
          throw new HttpRequestError(400, "invalid_request", `invalid ${key} value`);
        }
        nameCandidates.push(val);
      }
    }
    if (nameCandidates.length > 1) {
      throw new HttpRequestError(
        400,
        "invalid_request",
        "conflicting member name alias fields",
      );
    }
    const bodyName = nameCandidates[0] ?? null;

    let memberName: string;
    if (urlMemberName !== null) {
      if (bodyName !== null && bodyName !== urlMemberName) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "body member name does not match URL member name",
        );
      }
      memberName = urlMemberName;
    } else {
      if (bodyName === null) {
        throw new HttpRequestError(
          400,
          "invalid_request",
          "name is required for member mutations",
        );
      }
      memberName = bodyName;
    }

    const target = this.#store.getMember(swarmId, memberName);
    if (this.#agentChat && target) {
      if ((target.owner?.id ?? "bench") !== caller.viewerId) {
        throw new HttpRequestError(403, "forbidden", "Only the agent owner can change its settings");
      }
      const preferencesOnly = action === "update_budget" && !body.force && isPlainObject(body.budget) &&
        Object.keys(body.budget).every(key => ["thinking", "instructions", "trigger"].includes(key));
      if (target.conversation?.startsWith("project:") && !preferencesOnly) {
        throw new HttpRequestError(403, "forbidden", "Manage dynamic agents in Project");
      }
      if (target.roleId === "coordinator" && action === "archive") {
        throw new HttpRequestError(400, "invalid_request", "Pause a coordinator instead of removing it");
      }
    }
    if (isPlainObject(body.budget)) {
      if (body.budget.guestParticipationLimit !== undefined &&
          (!this.#agentChat || caller.viewerId !== "bench" || action !== "update_budget" ||
           !target || !channelCoordinator(target))) {
        throw new HttpRequestError(403, "forbidden", "Only the channel owner can set the guest limit on the shared coordinator");
      }
      const ids = body.budget.workTools ?? target?.budget.workTools;
      if (ids !== undefined && !(Array.isArray(ids) && ids.length === 0)) {
        if (!this.#projects) throw new HttpRequestError(400, "invalid_request", "Work tools unavailable");
        const context = typeof body.budget.contextTokens === "number" ? body.budget.contextTokens : target?.budget.contextTokens;
        this.#projects.validateTools(ids, context);
      }
    }
    const meteredAlias = pickAlias<unknown>(body, "meteredOptIn", "metered_opt_in");
    if (meteredAlias.present && typeof meteredAlias.value !== "boolean") {
      throw new HttpRequestError(
        400,
        "invalid_request",
        "meteredOptIn must be a boolean",
      );
    }
    const meteredOptIn = meteredAlias.value as boolean | undefined;

    if (body.force !== undefined && typeof body.force !== "boolean") {
      throw new HttpRequestError(400, "invalid_request", "force must be a boolean");
    }
    const force = body.force as boolean | undefined;

    switch (action) {
      case "hire": {
        const roleIdAlias = pickAlias<unknown>(body, "roleId", "role_id");
        if (this.#agentChat && (roleIdAlias.value === "coordinator" || memberName === "coordinator" ||
            memberName.startsWith("coord-") || body.roleSpec !== undefined)) {
          throw new HttpRequestError(400, "invalid_request", "Use join for a personal coordinator and a registered role for other agents");
        }
        if (this.#agentChat && typeof body.conversation === "string" && body.conversation.startsWith("project:")) {
          throw new HttpRequestError(400, "invalid_request", "Only Projects can create dynamic agents");
        }
        if (this.#agentChat && typeof roleIdAlias.value === "string" &&
            Buffer.byteLength(this.#store.getRole(roleIdAlias.value)?.instructions ?? "") > 2048)
          throw new HttpRequestError(400, "invalid_request", "Choose a chat role with at most 2,048 UTF-8 instruction bytes.");
        const specialty = body.specialty;
        if (specialty !== undefined && (roleIdAlias.value !== "specialist" ||
            typeof specialty !== "string" || specialty.trim() !== specialty ||
            !/^[\p{L}\p{N}][\p{L}\p{N} .+&()_-]{0,79}$/u.test(specialty))) {
          throw new HttpRequestError(400, "invalid_request", "Enter a short specialty such as 3D animation");
        }
        if (!roleIdAlias.present || typeof roleIdAlias.value !== "string" || roleIdAlias.value.length === 0) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "roleId is required for hire action",
          );
        }
        const wsAlias = pickAlias<unknown>(body, "workspaceMode", "workspace_mode");
        if (
          wsAlias.present &&
          wsAlias.value !== "inherit" &&
          wsAlias.value !== "branch" &&
          wsAlias.value !== "share"
        ) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "invalid workspaceMode value",
          );
        }
        const wtAlias = pickAlias<unknown>(body, "worktreePath", "worktree_path");
        if (wtAlias.present && wtAlias.value !== null && typeof wtAlias.value !== "string") {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "worktreePath must be a string or null",
          );
        }
        if (
          body.conversation !== undefined &&
          body.conversation !== null &&
          typeof body.conversation !== "string"
        ) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "conversation must be a string or null",
          );
        }
        if (
          body.model !== undefined &&
          body.model !== null &&
          typeof body.model !== "string"
        ) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "model must be a string or null",
          );
        }
        const reqIdAlias = pickAlias<unknown>(body, "request_id", "requestId");
        if (
          reqIdAlias.present &&
          reqIdAlias.value !== null &&
          typeof reqIdAlias.value !== "string"
        ) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "request_id must be a string or null",
          );
        }
        const budget =
          body.budget !== undefined ? parseBudgetPatch(body.budget) : undefined;

        const existedBefore = this.#store.getMember(swarmId, memberName) !== undefined;
        const member = this.#store.hireMember({
          boardId: swarmId,
          name: memberName,
          roleId: roleIdAlias.value,
          owner: this.#agentChat ? { id: caller.viewerId, username: caller.postFrom } : undefined,
          specialty: specialty as string | undefined,
          roleSpec: body.roleSpec as RoleSpec | undefined,
          conversation: body.conversation as string | null | undefined,
          workspaceMode: wsAlias.value as WorkspaceMode | undefined,
          worktreePath: wtAlias.value as string | null | undefined,
          model: body.model as string | null | undefined,
          budget,
          meteredOptIn,
          requestId: reqIdAlias.value as string | null | undefined,
        });
        writeJson(res, existedBefore ? 200 : 201, {
          ok: true,
          action: "hire",
          member,
        });
        return;
      }

      case "pause": {
        const member = this.#store.pauseMember({
          boardId: swarmId,
          memberName,
        });
        writeJson(res, 200, { ok: true, action: "pause", member });
        return;
      }

      case "resume": {
        const member = this.#store.resumeMember({
          boardId: swarmId,
          memberName,
          meteredOptIn,
          force,
        });
        writeJson(res, 200, { ok: true, action: "resume", member });
        return;
      }

      case "archive": {
        const member = this.#store.archiveMember({
          boardId: swarmId,
          memberName,
        });
        writeJson(res, 200, { ok: true, action: "archive", member });
        return;
      }

      case "restore": {
        const member = this.#store.restoreMember({
          boardId: swarmId,
          memberName,
          meteredOptIn,
        });
        writeJson(res, 200, { ok: true, action: "restore", member });
        return;
      }

      case "set_model": {
        if (
          !Object.prototype.hasOwnProperty.call(body, "model") ||
          (body.model !== null && typeof body.model !== "string")
        ) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "model (string or null) is required for set_model action",
          );
        }
        const member = this.#store.setMemberModel({
          boardId: swarmId,
          memberName,
          model: body.model,
          meteredOptIn,
          force,
        });
        writeJson(res, 200, { ok: true, action: "set_model", member });
        return;
      }

      case "update_budget": {
        if (body.budget === undefined) {
          throw new HttpRequestError(
            400,
            "invalid_request",
            "budget object is required for update_budget action",
          );
        }
        const budget = parseBudgetPatch(body.budget);
        const member = this.#store.updateMemberBudget({
          boardId: swarmId,
          memberName,
          budget,
          meteredOptIn,
        });
        writeJson(res, 200, { ok: true, action: "update_budget", member });
        return;
      }

      default:
        throw new HttpRequestError(
          400,
          "invalid_request",
          `unsupported member action "${action}"`,
        );
    }
  }

  #handleReplayExport(
    req: IncomingMessage,
    res: ServerResponse,
    isHead: boolean,
    swarmId: string,
    query: URLSearchParams,
  ): void {
    // Always enforce secret scrubbing on replay exports.
    const bundle = exportBoardReplayFromStore(this.#store, swarmId, {
      scrubSecrets: true,
    });
    const acceptHeader = getSingleHeader(req, "accept", 400);
    const safeId = safeDownloadFilenameId(swarmId);

    if (wantsJsonReplay(query, acceptHeader)) {
      const payload = {
        boardId: swarmId,
        board_jsonl: bundle.boardJsonl,
        members_json: bundle.membersJson,
        posts: bundle.posts,
        members: bundle.members,
        redactionCount: bundle.redactionCount,
      };
      setSecurityHeaders(res);
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="swarm-${safeId}-replay.json"`,
      );
      writeJson(res, 200, payload, isHead);
      return;
    }

    setSecurityHeaders(res);
    res.setHeader("Content-Type", "application/x-ndjson; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="board.jsonl"');
    res.setHeader("Content-Length", Buffer.byteLength(bundle.boardJsonl, "utf8"));
    res.writeHead(200);
    if (isHead) {
      res.end();
      return;
    }
    res.end(bundle.boardJsonl);
  }

  async #handleSwarmPolicy(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    swarmId: string,
  ): Promise<void> {
    if (!this.#store.getBoardSummary(swarmId)) {
      writeError(res, 404, "not_found", `swarm "${swarmId}" not found`, isHead);
      return;
    }
    if (method === "GET" || method === "HEAD") {
      writeJson(res, 200, { policy: this.#store.getPolicy() }, isHead);
      return;
    }
    if (method === "PATCH" || method === "PUT") {
      const body = (await readJsonBody(req, this.#maxBodyBytes, {
        required: true,
      }))!;
      const updated =
        method === "PUT"
          ? this.#store.setPolicy(body as unknown as PolicyConfig)
          : this.#store.updatePolicy(body as Partial<PolicyConfig>);
      writeJson(res, 200, { policy: updated });
      return;
    }
    writeError(res, 405, "method_not_allowed", "policy requires GET, PATCH, or PUT", isHead);
  }

  async #handleSwarmRoles(
    req: IncomingMessage,
    res: ServerResponse,
    method: string,
    isHead: boolean,
    swarmId: string,
  ): Promise<void> {
    if (!this.#store.getBoardSummary(swarmId)) {
      writeError(res, 404, "not_found", `swarm "${swarmId}" not found`, isHead);
      return;
    }
    if (method === "GET" || method === "HEAD") {
      writeJson(res, 200, { roles: this.#store.listRoles() }, isHead);
      return;
    }
    if (method === "POST" || method === "PUT") {
      if (this.#agentChat) return writeError(res, 403, "forbidden", "Agent chat roles are protected. Edit agent preferences instead.");
      const body = (await readJsonBody(req, this.#maxBodyBytes, {
        required: true,
      }))!;
      const saved = this.#store.putRole(body as unknown as RoleSpec);
      writeJson(res, 200, { role: saved });
      return;
    }
    writeError(res, 405, "method_not_allowed", "roles requires GET, POST, or PUT", isHead);
  }
}
