/**
 * Deterministic `board.jsonl` and `members.json` replay exporter and secret
 * scrubber for `anvil.swarm` matching `contracts/swarm-board.v1.json`.
 *
 * Implements:
 * - Deterministic `board.jsonl` serialization (one JSON object per line sorted
 *   strictly by ascending `seq`, fail-closed on duplicate `seq`)
 * - Deterministic `members.json` serialization (sorted by code-point ascending
 *   member `name` with canonical field order preserving `tokensUsed`, `budget`,
 *   `paused`, `fallbackActive`, `roleSource`, `workspaceMode`, `archived`, etc.)
 * - Secret scrubber redacting bearer tokens, `sk-...` / provider API keys,
 *   PEM private key blocks, inline credential assignments, and credential-shaped
 *   JSON fields without corrupting safe numeric fields like `tokensUsed`
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { basename, join } from "node:path";

import { assertBoardPost, assertSwarmBoard } from "./contract.ts";
import type { BoardPost, SwarmBoard, SwarmMember } from "./contract.ts";
import type { SwarmStore } from "./server.ts";

export const REDACTED_VALUE = "[REDACTED]";

export type ReplayErrorCode =
  | "BOARD_NOT_FOUND"
  | "DUPLICATE_SEQ"
  | "INVALID_JSONL"
  | "UNSAFE_PATH";

export class ReplayError extends Error {
  readonly code: ReplayErrorCode;

  constructor(code: ReplayErrorCode, message: string) {
    super(message);
    this.name = "ReplayError";
    this.code = code;
  }
}

export interface ReplayExportOptions {
  /** Whether to scrub secret patterns before returning/writing artifacts. Default `true`. */
  readonly scrubSecrets?: boolean;
}

export interface BoardReplayBundle {
  readonly boardJsonl: string;
  readonly membersJson: string;
  readonly posts: BoardPost[];
  readonly members: SwarmMember[];
  readonly redactionCount: number;
}

export interface WriteBoardReplayResult {
  readonly boardJsonlPath: string;
  readonly membersJsonPath: string;
}

/**
 * Exact normalized (lowercase, non-alphanumeric stripped) key names that hold
 * credentials or secrets. Intentionally excludes `tokensused`, `maxtokens`,
 * `defaultmaxtokens`, `deltatokens`, etc.
 */
const CREDENTIAL_KEY_NAMES = new Set<string>([
  "acai1",
  "apikey",
  "apitoken",
  "accesstoken",
  "ari1",
  "authtoken",
  "authorization",
  "bearer",
  "bearertoken",
  "clientsecret",
  "cookie",
  "credential",
  "credentials",
  "csrf1",
  "csrftoken",
  "hmacsecret",
  "hrt1",
  "idtoken",
  "passwd",
  "password",
  "privatekey",
  "refreshtoken",
  "secret",
  "secretkey",
  "sessiontoken",
  "setcookie",
  "signingkey",
  "token",
  "xanvilconnectidentity",
  "xanvilcsrftoken",
  "xapikey",
]);

function normalizeKeyName(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function isCredentialFieldName(key: string): boolean {
  return CREDENTIAL_KEY_NAMES.has(normalizeKeyName(key));
}

function compareCodePoints(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// Ordered from most structured/multi-line patterns to inline tokens.
const PEM_PRIVATE_KEY_PATTERN =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

// HTTP(S)/Git/FTP URL userinfo (e.g. `https://user:pass@host`, `https://token@host`,
// `git://user:pass@host`) strictly bounded inside the URL authority.
const HTTP_GIT_URL_USERINFO_PATTERN =
  /\b((?:https?|git|ftps?):\/\/)([^\s/?#"'<>),;}\]]+)(@[A-Za-z0-9._:\[\]-]+)/gi;

// Any other RFC 3986 `scheme://user:pass@host` URL carrying an explicit password.
const GENERIC_URL_PASSWORD_USERINFO_PATTERN =
  /\b([a-z][a-z0-9+.-]*:\/\/)([^\s/?#"'<>),;}\]:]+:[^\s/?#"'<>),;}\]]+)(@[A-Za-z0-9._:\[\]-]+)/gi;

const BEARER_TOKEN_PATTERN =
  /\b((?:Bearer|Basic)\s+)(?=[A-Za-z0-9._~+/=-]{8,})[A-Za-z0-9_~+/=-]+(?:\.[A-Za-z0-9_~+/=-]+)*/gi;

// Anvil signed tokens (`acai1.`, `ari1.`, `hrt1.`, `csrf1.`) including padded base64 (`=`, `==`).
const ANVIL_SIGNED_TOKEN_PATTERN =
  /\b(?:acai1|ari1|hrt1|csrf1)\.[A-Za-z0-9_~+/=-]+(?:\.[A-Za-z0-9_~+/=-]+)*/gi;

// Standard third-party provider keys and standalone JWTs (including base64 padding).
const PROVIDER_SECRET_KEY_PATTERN =
  /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b|\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_+/=-]{6,}/g;

// Embedded JSON key/value credential fields inside text bodies, e.g.:
// `"api_key": "value"`, `"authorization": "Bearer ..."`, `"password": "a\"b"`, `"acai1": "..."`
const EMBEDDED_JSON_CREDENTIAL_PATTERN =
  /("(?:acai1|ari1|hrt1|csrf1|api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|session[_-]?token|csrf[_-]?token|client[_-]?secret|hmac[_-]?secret|private[_-]?key|signing[_-]?key|secret[_-]?key|secret|password|passwd|authorization|cookie|set-cookie|credentials?|token|x-api-key|x-anvil-csrf-token|x-anvil-connect-identity)"\s*:\s*")((?:\\.|[^"\\\r\n])*)(")/gi;

// Inline header or env/query assignments: `api_key=abc123`, `X-API-Key: xyz`, `password=hunter2`
const INLINE_CREDENTIAL_ASSIGNMENT_PATTERN =
  /\b(api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|session[_-]?token|csrf[_-]?token|client[_-]?secret|hmac[_-]?secret|private[_-]?key|signing[_-]?key|secret[_-]?key|password|passwd|x-api-key|x-anvil-csrf-token|x-anvil-connect-identity|acai1|ari1|hrt1|csrf1|secret|token)(\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}"']+)/gi;

const BENIGN_PARSER_TOKEN_PREFIX = /\bunexpected\s+$/i;
const BENIGN_PARSER_TOKEN_SENTINELS = new Set([
  "eof",
  "eol",
  "undefined",
  "null",
]);
const PUNCTUATION_ONLY_VALUE = /^[{}[\]()<>,.;:!?\s]+$/;

interface ScrubCounter {
  count: number;
}

function scrubTextWithCounter(text: string, counter: ScrubCounter): string {
  if (typeof text !== "string" || text.length === 0) {
    return text;
  }

  let out = text;

  out = out.replace(PEM_PRIVATE_KEY_PATTERN, () => {
    counter.count += 1;
    return REDACTED_VALUE;
  });

  out = out.replace(
    HTTP_GIT_URL_USERINFO_PATTERN,
    (_match, scheme: string, userinfo: string, hostPart: string) => {
      if (userinfo === REDACTED_VALUE) {
        return `${scheme}${userinfo}${hostPart}`;
      }
      counter.count += 1;
      return `${scheme}${REDACTED_VALUE}${hostPart}`;
    },
  );

  out = out.replace(
    GENERIC_URL_PASSWORD_USERINFO_PATTERN,
    (_match, scheme: string, userinfo: string, hostPart: string) => {
      if (userinfo === REDACTED_VALUE) {
        return `${scheme}${userinfo}${hostPart}`;
      }
      counter.count += 1;
      return `${scheme}${REDACTED_VALUE}${hostPart}`;
    },
  );

  out = out.replace(
    EMBEDDED_JSON_CREDENTIAL_PATTERN,
    (_match, prefix: string, value: string, suffix: string) => {
      if (value === REDACTED_VALUE) {
        return `${prefix}${value}${suffix}`;
      }
      counter.count += 1;
      return `${prefix}${REDACTED_VALUE}${suffix}`;
    },
  );

  out = out.replace(BEARER_TOKEN_PATTERN, (_match, prefix: string) => {
    counter.count += 1;
    return `${prefix}${REDACTED_VALUE}`;
  });

  out = out.replace(ANVIL_SIGNED_TOKEN_PATTERN, () => {
    counter.count += 1;
    return REDACTED_VALUE;
  });

  out = out.replace(PROVIDER_SECRET_KEY_PATTERN, () => {
    counter.count += 1;
    return REDACTED_VALUE;
  });

  out = out.replace(
    INLINE_CREDENTIAL_ASSIGNMENT_PATTERN,
    (
      match,
      key: string,
      sep: string,
      rawVal: string,
      offset: number,
      source: string,
    ) => {
      const stripped = rawVal.replace(/^["']|["']$/g, "");
      if (stripped === REDACTED_VALUE) {
        return `${key}${sep}${rawVal}`;
      }
      if (key.toLowerCase() === "token" && sep.trim() === ":") {
        if (stripped.length === 0 || PUNCTUATION_ONLY_VALUE.test(stripped)) {
          return match;
        }
        const before = source.slice(Math.max(0, offset - 20), offset);
        if (
          BENIGN_PARSER_TOKEN_PREFIX.test(before) &&
          ([...stripped].length === 1 ||
            BENIGN_PARSER_TOKEN_SENTINELS.has(stripped.toLowerCase()))
        ) {
          return match;
        }
      }
      // Preserve quoted style if originally quoted.
      counter.count += 1;
      if (rawVal.startsWith('"') && rawVal.endsWith('"')) {
        return `${key}${sep}"${REDACTED_VALUE}"`;
      }
      if (rawVal.startsWith("'") && rawVal.endsWith("'")) {
        return `${key}${sep}'${REDACTED_VALUE}'`;
      }
      return `${key}${sep}${REDACTED_VALUE}`;
    },
  );

  return out;
}

/**
 * Redacts bearer tokens, `sk-...` / provider API keys, PEM private key blocks,
 * inline credential assignments, and embedded credential JSON fields from `text`.
 */
export function scrubSecretsFromText(text: string): string {
  const counter: ScrubCounter = { count: 0 };
  return scrubTextWithCounter(text, counter);
}

function scrubValueWithCounter(value: unknown, counter: ScrubCounter): unknown {
  if (typeof value === "string") {
    return scrubTextWithCounter(value, counter);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubValueWithCounter(item, counter));
  }
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(record)) {
      let nextVal: unknown;
      if (isCredentialFieldName(k) && v !== null && v !== undefined) {
        if (v !== REDACTED_VALUE) {
          counter.count += 1;
        }
        nextVal = REDACTED_VALUE;
      } else {
        nextVal = scrubValueWithCounter(v, counter);
      }
      Object.defineProperty(out, k, {
        value: nextVal,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

/**
 * Deeply scrubs secrets from a JSON-compatible object, array, or string,
 * redacting credential-shaped field names while preserving safe metadata
 * such as `tokensUsed` and `maxTokens`.
 */
export function scrubSecretsFromValue<T>(value: T): T {
  const counter: ScrubCounter = { count: 0 };
  return scrubValueWithCounter(value, counter) as T;
}

function canonicalizePost(
  post: BoardPost,
  scrub: boolean,
  counter: ScrubCounter,
): BoardPost {
  const body = scrub ? scrubTextWithCounter(post.body, counter) : post.body;
  const requestId =
    post.requestId !== null && scrub
      ? scrubTextWithCounter(post.requestId, counter)
      : post.requestId;

  return {
    seq: post.seq,
    at: post.at,
    from: post.from,
    kind: post.kind,
    body,
    mentions: [...post.mentions],
    requestId,
  };
}

function canonicalizeMember(
  member: SwarmMember,
  scrub: boolean,
  counter: ScrubCounter,
): SwarmMember {
  const roleTitle = scrub
    ? scrubTextWithCounter(member.roleTitle, counter)
    : member.roleTitle;
  const worktreePath =
    member.worktreePath !== null && scrub
      ? scrubTextWithCounter(member.worktreePath, counter)
      : member.worktreePath;
  const conversation =
    member.conversation !== null && scrub
      ? scrubTextWithCounter(member.conversation, counter)
      : member.conversation;

  return {
    name: member.name,
    ...(member.owner && { owner: {
      id: member.owner.id,
      username: scrub ? scrubTextWithCounter(member.owner.username, counter) : member.owner.username,
    } }),
    roleId: member.roleId,
    roleTitle,
    roleSource: member.roleSource,
    conversation,
    workspaceMode: member.workspaceMode,
    worktreePath,
    model: member.model,
    budget: {
      ...member.budget,
      allowedProviders: [...member.budget.allowedProviders],
    },
    tokensUsed: member.tokensUsed,
    paused: member.paused,
    fallbackActive: member.fallbackActive,
    archived: member.archived,
    joinedAt: member.joinedAt,
  };
}

/**
 * Exports a deterministic `board.jsonl` and `members.json` replay bundle from
 * a `SwarmBoard` conforming strictly to `contracts/swarm-board.v1.json`.
 */
export function exportBoardReplay(
  board: SwarmBoard,
  options: ReplayExportOptions = {},
): BoardReplayBundle {
  const validated = assertSwarmBoard(board);
  const scrub = options.scrubSecrets ?? true;
  const counter: ScrubCounter = { count: 0 };

  const sortedPosts = [...validated.posts].sort((a, b) => a.seq - b.seq);
  let prevSeq = 0;
  const posts: BoardPost[] = [];
  for (const rawPost of sortedPosts) {
    if (rawPost.seq === prevSeq) {
      throw new ReplayError(
        "DUPLICATE_SEQ",
        `Duplicate board post seq ${rawPost.seq} cannot be exported deterministically`,
      );
    }
    prevSeq = rawPost.seq;
    posts.push(canonicalizePost(rawPost, scrub, counter));
  }

  const members: SwarmMember[] = [...validated.members]
    .sort((a, b) => compareCodePoints(a.name, b.name))
    .map((member) => canonicalizeMember(member, scrub, counter));

  const boardJsonl =
    posts.length === 0
      ? ""
      : `${posts.map((post) => JSON.stringify(post)).join("\n")}\n`;
  const membersJson = `${JSON.stringify(members, null, 2)}\n`;

  return {
    boardJsonl,
    membersJson,
    posts,
    members,
    redactionCount: counter.count,
  };
}

/**
 * Exports a deterministic replay bundle directly from a `SwarmStore` board.
 */
export function exportBoardReplayFromStore(
  store: SwarmStore,
  boardId: string,
  options: ReplayExportOptions = {},
): BoardReplayBundle {
  const board = store.getBoard(boardId);
  if (!board) {
    throw new ReplayError(
      "BOARD_NOT_FOUND",
      `Swarm board "${boardId}" not found`,
    );
  }
  return exportBoardReplay(board, options);
}

function stripTrailingSlashes(pathValue: string): string {
  if (pathValue.length <= 1) {
    return pathValue;
  }
  let end = pathValue.length;
  while (end > 1 && (pathValue[end - 1] === "/" || pathValue[end - 1] === "\\")) {
    end -= 1;
  }
  return pathValue.slice(0, end);
}

function tryLstat(pathValue: string) {
  try {
    return lstatSync(pathValue);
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

function assertSafeTargetFile(targetPath: string): void {
  const st = tryLstat(targetPath);
  if (st === null) {
    return;
  }
  if (st.isSymbolicLink()) {
    throw new ReplayError(
      "UNSAFE_PATH",
      `Refusing to overwrite symlinked replay file "${targetPath}"`,
    );
  }
  if (!st.isFile()) {
    throw new ReplayError(
      "UNSAFE_PATH",
      `Refusing to overwrite non-regular replay target "${targetPath}"`,
    );
  }
}

function atomicWritePrivateFile(
  dirPath: string,
  targetPath: string,
  content: string,
): void {
  assertSafeTargetFile(targetPath);

  const tmpName = `.${basename(targetPath)}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
  const tmpPath = join(dirPath, tmpName);
  const openFlags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW ?? 0);

  let fd: number | null = null;
  let renamed = false;
  try {
    fd = openSync(tmpPath, openFlags, 0o600);
    fchmodSync(fd, 0o600);

    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) {
        throw new Error(`Short write while writing replay temp file "${tmpPath}"`);
      }
      offset += written;
    }

    fsyncSync(fd);
    closeSync(fd);
    fd = null;

    assertSafeTargetFile(targetPath);
    renameSync(tmpPath, targetPath);
    renamed = true;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Best-effort close on error path.
      }
    }
    if (!renamed) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // Best-effort cleanup of temp file on failure.
      }
    }
  }
}

/**
 * Writes `board.jsonl` and `members.json` to `dirPath` using symlink-safe
 * atomic `0600` temp files (`O_CREAT|O_EXCL|O_NOFOLLOW` + `fsyncSync` +
 * `renameSync`). Fails closed if `dirPath`, `board.jsonl`, or `members.json`
 * is a symlink or non-expected filesystem entry.
 */
export function writeBoardReplay(
  dirPath: string,
  bundle: BoardReplayBundle,
): WriteBoardReplayResult {
  if (typeof dirPath !== "string" || dirPath.trim().length === 0) {
    throw new ReplayError("UNSAFE_PATH", "Replay directory path must be non-empty");
  }
  const normalizedDir = stripTrailingSlashes(dirPath);
  const preStat = tryLstat(normalizedDir);
  if (preStat !== null) {
    if (preStat.isSymbolicLink()) {
      throw new ReplayError(
        "UNSAFE_PATH",
        `Refusing to write replay bundle into symlinked directory "${normalizedDir}"`,
      );
    }
    if (!preStat.isDirectory()) {
      throw new ReplayError(
        "UNSAFE_PATH",
        `Replay destination "${normalizedDir}" exists and is not a directory`,
      );
    }
  } else {
    mkdirSync(normalizedDir, { recursive: true, mode: 0o700 });
    const postStat = tryLstat(normalizedDir);
    if (postStat === null || postStat.isSymbolicLink() || !postStat.isDirectory()) {
      throw new ReplayError(
        "UNSAFE_PATH",
        `Replay destination "${normalizedDir}" is not a real directory`,
      );
    }
  }

  const boardJsonlPath = join(normalizedDir, "board.jsonl");
  const membersJsonPath = join(normalizedDir, "members.json");

  // Validate both targets before writing either file so a symlink on one fails closed cleanly.
  assertSafeTargetFile(boardJsonlPath);
  assertSafeTargetFile(membersJsonPath);

  atomicWritePrivateFile(normalizedDir, boardJsonlPath, bundle.boardJsonl);
  atomicWritePrivateFile(normalizedDir, membersJsonPath, bundle.membersJson);

  return { boardJsonlPath, membersJsonPath };
}

/**
 * Parses a `board.jsonl` string back into validated `BoardPost[]`, verifying
 * strictly ascending `seq` ordering.
 */
export function parseBoardJsonl(jsonl: string): BoardPost[] {
  if (typeof jsonl !== "string") {
    throw new ReplayError("INVALID_JSONL", "board.jsonl input must be a string");
  }
  const lines = jsonl
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  const posts: BoardPost[] = [];
  let prevSeq = 0;
  for (let i = 0; i < lines.length; i += 1) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(lines[i]);
    } catch (err) {
      throw new ReplayError(
        "INVALID_JSONL",
        `Invalid JSON on board.jsonl line ${i + 1}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    const post = assertBoardPost(parsed);
    if (post.seq <= prevSeq) {
      throw new ReplayError(
        "INVALID_JSONL",
        `board.jsonl line ${i + 1} has non-ascending seq ${post.seq} after ${prevSeq}`,
      );
    }
    prevSeq = post.seq;
    posts.push(post);
  }
  return posts;
}
