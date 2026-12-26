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

import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { assertBoardPost, assertSwarmBoard } from "./contract.ts";
import type { BoardPost, SwarmBoard, SwarmMember } from "./contract.ts";
import type { SwarmStore } from "./server.ts";

export const REDACTED_VALUE = "[REDACTED]";

export type ReplayErrorCode =
  | "BOARD_NOT_FOUND"
  | "DUPLICATE_SEQ"
  | "INVALID_JSONL";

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
  "csrftoken",
  "hmacsecret",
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

const BEARER_TOKEN_PATTERN =
  /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}/gi;

const PROVIDER_SECRET_KEY_PATTERN =
  /\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|(?:acai1|ari1)\.[A-Za-z0-9._~+/=-]{8,})\b/g;

// Embedded JSON key/value credential fields inside text bodies, e.g.:
// `"api_key": "value"`, `"authorization": "Bearer ..."`, `"password": "a\"b"`, `"acai1": "..."`
const EMBEDDED_JSON_CREDENTIAL_PATTERN =
  /("(?:acai1|ari1|api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|session[_-]?token|csrf[_-]?token|client[_-]?secret|hmac[_-]?secret|private[_-]?key|signing[_-]?key|secret[_-]?key|secret|password|passwd|authorization|cookie|set-cookie|credentials?|token|x-api-key)"\s*:\s*")((?:\\.|[^"\\\r\n])*)(")/gi;

// Inline header or env/query assignments: `api_key=abc123`, `X-API-Key: xyz`, `password=hunter2`
const INLINE_CREDENTIAL_ASSIGNMENT_PATTERN =
  /\b(api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|session[_-]?token|client[_-]?secret|hmac[_-]?secret|private[_-]?key|signing[_-]?key|secret[_-]?key|password|passwd|x-api-key|acai1|ari1|secret|token)(\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}"']+)/gi;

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

  out = out.replace(PROVIDER_SECRET_KEY_PATTERN, () => {
    counter.count += 1;
    return REDACTED_VALUE;
  });

  out = out.replace(
    INLINE_CREDENTIAL_ASSIGNMENT_PATTERN,
    (_match, key: string, sep: string, rawVal: string) => {
      const stripped = rawVal.replace(/^["']|["']$/g, "");
      if (stripped === REDACTED_VALUE) {
        return `${key}${sep}${rawVal}`;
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
    roleId: member.roleId,
    roleTitle,
    roleSource: member.roleSource,
    conversation,
    workspaceMode: member.workspaceMode,
    worktreePath,
    model: member.model,
    budget: {
      allowedProviders: [...member.budget.allowedProviders],
      maxTokens: member.budget.maxTokens,
      onLimit: member.budget.onLimit,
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

/**
 * Writes `board.jsonl` and `members.json` to `dirPath` with restrictive `0600`
 * file permissions.
 */
export function writeBoardReplay(
  dirPath: string,
  bundle: BoardReplayBundle,
): WriteBoardReplayResult {
  mkdirSync(dirPath, { recursive: true });
  const boardJsonlPath = join(dirPath, "board.jsonl");
  const membersJsonPath = join(dirPath, "members.json");
  writeFileSync(boardJsonlPath, bundle.boardJsonl, {
    encoding: "utf8",
    mode: 0o600,
  });
  chmodSync(boardJsonlPath, 0o600);
  writeFileSync(membersJsonPath, bundle.membersJson, {
    encoding: "utf8",
    mode: 0o600,
  });
  chmodSync(membersJsonPath, 0o600);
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
