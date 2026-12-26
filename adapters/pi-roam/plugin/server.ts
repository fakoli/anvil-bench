import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { KeyObject } from "node:crypto";

export const ARI1_PREFIX = "ari1";
export const ARI1_VERSION = 1;
export const ARI1_HEADER_NAME = "x-anvil-roam-identity";
export const MAX_ARI1_TTL_SECONDS = 30;
export const MAX_ARI1_TOKEN_BYTES = 2048;
export const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 5;
export const MAX_ALLOWED_CLOCK_SKEW_SECONDS = 5;
export const DEFAULT_REPLAY_CAPACITY = 50000;
export const ED25519_SIG_BYTES = 64;
export const ED25519_SIG_B64_LEN = 86;
export const MAX_UNIX_TIMESTAMP = 253402300799; // 9999-12-31T23:59:59Z

export const DEFAULT_PUBLIC_KEY_PATH = "/etc/pi/roam-proxy.pub";
export const DEFAULT_SANDBOX_CONFIG_PATH = "/etc/pi/sandbox.json";
export const DEFAULT_ACCESS_STORE_PATH =
  "/sandbox/data/d/anvil-connect-access.json";
export const DEFAULT_THEME_CSS_PATH =
  "/etc/pi/plugins/anvil-bench-shell/theme.css";
export const MAX_POST_BODY_BYTES = 4 * 1024;
export const PROVIDER_ID = "anvil-connect";
export const SIGN_IN_PREFIX = "/_pi-roam/sign-in/anvil-connect/";
export const REDEEM_PATH = "/_pi-roam/sign-in/anvil-connect/redeem";
export const THEME_CSS_PATH = "/_pi-roam/plugins/anvil-bench-shell/theme.css";

export const ARI1_REQUIRED_CLAIMS = [
  "v",
  "sandbox_id",
  "sub",
  "username",
  "role",
  "iat",
  "exp",
  "jti",
] as const;

const SANDBOX_REQUIRED_KEYS = [
  "sandbox_id",
  "owner_principal",
  "owner_username",
  "public_origin",
] as const;

const SANDBOX_ALLOWED_KEYS = [
  ...SANDBOX_REQUIRED_KEYS,
  "admin_only",
] as const;

const MAX_PUBLIC_KEY_FILE_BYTES = 16 * 1024;
const MAX_SANDBOX_CONFIG_FILE_BYTES = 64 * 1024;
const MAX_ACCESS_STORE_FILE_BYTES = 1024 * 1024;
const MAX_THEME_CSS_FILE_BYTES = 256 * 1024;
const BUNDLED_THEME_CSS_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../plugins/anvil-bench-shell/theme.css",
);
const ED25519_SPKI_DER_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PRINCIPAL_RE = /^human:[0-9a-f]{64}$/;
const LOWER_HEX_32_RE = /^[0-9a-f]{32}$/;
const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const POSITIVE_INT_RE = /^(?:0|[1-9][0-9]*)$/;
const UTF8_FATAL_DECODER = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
});

export type AriRole = "member" | "admin";

export type AriErrorCode =
  | "invalid_config"
  | "invalid_key"
  | "symlink_forbidden"
  | "missing_identity"
  | "token_too_large"
  | "malformed_token"
  | "invalid_signature"
  | "missing_claim"
  | "unknown_claim"
  | "duplicate_claim"
  | "invalid_claim"
  | "claim_mismatch"
  | "token_expired"
  | "token_not_yet_valid"
  | "replay_detected"
  | "replay_cache_full"
  | "uninvited"
  | "admin_only_forbidden"
  | "admin_only_role_required"
  | "invites_disabled"
  | "invalid_invite"
  | "payload_too_large"
  | "method_not_allowed"
  | "not_found";

export interface Ari1Claims {
  v: number;
  sandbox_id: string;
  sub: string;
  username: string;
  role: AriRole;
  iat: number;
  exp: number;
  jti: string;
}

export interface SandboxConfig {
  sandbox_id: string;
  owner_principal: string;
  owner_username: string;
  public_origin: string;
  admin_only: boolean;
}

export interface CollaboratorRecord {
  sub: string;
  role: AriRole;
  username: string;
  redeemed_at_ms: number;
}

export interface InviteCreateOptions {
  token?: string;
  role?: AriRole;
  expiresAtMs?: number;
  maxUses?: number;
}

export interface InviteRecord {
  token: string;
  sandbox_id: string;
  role: AriRole;
  expires_at_ms: number | null;
  max_uses: number;
  uses: number;
}

export interface InviteRedemptionResult {
  ok: boolean;
  role?: AriRole;
  error?: string;
}

export interface AccessStore {
  getCollaboratorRole(sub: string): AriRole | null | Promise<AriRole | null>;
  redeemInvite(
    token: string,
    claims: Ari1Claims,
  ): InviteRedemptionResult | Promise<InviteRedemptionResult>;
}

export interface SessionAdmission {
  ok: true;
  makes: "session";
  provider: string;
  sandbox_id: string;
  sub: string;
  username: string;
  role: AriRole;
  access: "owner" | "collaborator";
  is_owner: boolean;
  redeemed: boolean;
  jti: string;
  session?: Record<string, unknown>;
}

export interface DeniedAdmission {
  ok: false;
  makes: "none";
  code: AriErrorCode;
  error: string;
}

export type AdmissionBody = SessionAdmission | DeniedAdmission;

export interface AuthResponse {
  status: number;
  headers: Record<string, string>;
  body: AdmissionBody;
}

export interface Ari1VerifierConfig {
  publicKey: KeyObject;
  sandboxId?: string;
  maxTtlSeconds?: number;
  maxClockSkewSeconds?: number;
  replayCache?: ReplayCache;
  now?: () => number;
}

export interface AnvilConnectOptions {
  publicKeyPath?: string;
  sandboxConfigPath?: string;
  accessStorePath?: string;
  themeCssPath?: string;
  publicKeyPem?: string | Buffer;
  sandboxConfig?: SandboxConfig;
  accessStore?: AccessStore;
  replayCache?: ReplayCache;
  replayCapacity?: number;
  maxTtlSeconds?: number;
  maxClockSkewSeconds?: number;
  now?: () => number;
  onAdmit?: (
    admission: SessionAdmission,
    claims: Ari1Claims,
  ) => Record<string, unknown> | void | Promise<Record<string, unknown> | void>;
}

export interface RequestLike {
  method?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
  rawHeaders?: string[];
}

export class AriVerificationError extends Error {
  readonly code: AriErrorCode;
  readonly httpStatus: number;

  constructor(code: AriErrorCode, message: string, httpStatus = 403) {
    super(message);
    this.name = "AriVerificationError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  const hashA = crypto.createHash("sha256").update(bufA).digest();
  const hashB = crypto.createHash("sha256").update(bufB).digest();
  const hashesEqual = crypto.timingSafeEqual(hashA, hashB);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return hashesEqual && crypto.timingSafeEqual(bufA, bufB);
}

function isAllZero(buf: Buffer): boolean {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) {
    acc |= buf[i];
  }
  return acc === 0;
}

function isValidRole(role: string): role is AriRole {
  return role === "member" || role === "admin";
}

function isSafeClaimString(s: string, maxLen: number): boolean {
  if (s.length === 0 || (maxLen > 0 && Buffer.byteLength(s, "utf8") > maxLen)) {
    return false;
  }
  if (s.trim() !== s) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return false;
    }
  }
  return true;
}

function isSafeIdentifier(s: string, maxLen: number): boolean {
  if (s.length === 0 || (maxLen > 0 && Buffer.byteLength(s, "utf8") > maxLen)) {
    return false;
  }
  if (s === "." || s === "..") {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || code === 0x2f || code === 0x5c) {
      return false;
    }
  }
  return true;
}

function isSafeInviteToken(token: string): boolean {
  if (token.length === 0 || token.length > 256) {
    return false;
  }
  for (let i = 0; i < token.length; i++) {
    const code = token.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return false;
    }
  }
  return true;
}

export function decodeStrictBase64URL(segment: string): Buffer {
  if (segment.length === 0) {
    throw new AriVerificationError(
      "malformed_token",
      "empty base64url segment",
      403,
    );
  }
  if (!STRICT_BASE64URL_RE.test(segment)) {
    throw new AriVerificationError(
      "malformed_token",
      "invalid base64url character",
      403,
    );
  }
  if (segment.length % 4 === 1) {
    throw new AriVerificationError(
      "malformed_token",
      "invalid base64url length",
      403,
    );
  }
  const decoded = Buffer.from(segment, "base64url");
  // Reject non-canonical trailing unused bits (matches Go base64.RawURLEncoding.Strict()).
  if (decoded.toString("base64url") !== segment) {
    throw new AriVerificationError(
      "malformed_token",
      "non-canonical base64url encoding",
      403,
    );
  }
  return decoded;
}

interface ParsedJsonNumber {
  kind: "number";
  raw: string;
}

type ParsedJsonScalar = string | boolean | ParsedJsonNumber;

/**
 * Parses a flat RFC 8259 JSON object from raw UTF-8 bytes before any native
 * JSON.parse call, strictly rejecting invalid UTF-8, BOM, duplicate keys
 * (including escaped-key collisions), unknown keys, missing required keys,
 * null values, nested objects/arrays, and trailing data.
 */
export function parseStrictFlatJsonObject(
  rawBytes: Uint8Array,
  allowedKeys: readonly string[],
  requiredKeys: readonly string[],
  errorStatus = 403,
): Map<string, ParsedJsonScalar> {
  let text: string;
  try {
    text = UTF8_FATAL_DECODER.decode(rawBytes);
  } catch {
    throw new AriVerificationError(
      "malformed_token",
      "payload is not valid UTF-8",
      errorStatus,
    );
  }
  if (text.length > 0 && text.charCodeAt(0) === 0xfeff) {
    throw new AriVerificationError(
      "malformed_token",
      "unexpected UTF-8 BOM in JSON payload",
      errorStatus,
    );
  }

  const allowedSet = new Set<string>(allowedKeys);
  const fields = new Map<string, ParsedJsonScalar>();
  let pos = 0;
  const len = text.length;

  function skipWhitespace(): void {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseHex4(): number {
    if (pos + 4 > len) {
      throw new AriVerificationError(
        "malformed_token",
        "truncated unicode escape in JSON string",
        errorStatus,
      );
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const c = text.charCodeAt(pos + i);
      let digit = -1;
      if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
      else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
      else if (c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
      if (digit < 0) {
        throw new AriVerificationError(
          "malformed_token",
          "invalid hex digit in JSON unicode escape",
          errorStatus,
        );
      }
      val = (val << 4) | digit;
    }
    pos += 4;
    return val;
  }

  function parseString(): string {
    if (pos >= len || text.charCodeAt(pos) !== 0x22) {
      throw new AriVerificationError(
        "malformed_token",
        "expected JSON string",
        errorStatus,
      );
    }
    pos++; // skip opening quote
    let out = "";
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x22) {
        pos++; // skip closing quote
        return out;
      }
      if (ch < 0x20) {
        throw new AriVerificationError(
          "malformed_token",
          "unescaped control character in JSON string",
          errorStatus,
        );
      }
      if (ch === 0x5c) {
        pos++;
        if (pos >= len) {
          throw new AriVerificationError(
            "malformed_token",
            "unterminated escape sequence in JSON string",
            errorStatus,
          );
        }
        const esc = text.charCodeAt(pos);
        pos++;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = parseHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                pos + 2 > len ||
                text.charCodeAt(pos) !== 0x5c ||
                text.charCodeAt(pos + 1) !== 0x75
              ) {
                throw new AriVerificationError(
                  "malformed_token",
                  "unpaired high surrogate in JSON string",
                  errorStatus,
                );
              }
              pos += 2;
              const low = parseHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new AriVerificationError(
                  "malformed_token",
                  "invalid low surrogate in JSON string",
                  errorStatus,
                );
              }
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new AriVerificationError(
                "malformed_token",
                "unexpected lone low surrogate in JSON string",
                errorStatus,
              );
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new AriVerificationError(
              "malformed_token",
              "invalid escape sequence in JSON string",
              errorStatus,
            );
        }
      } else {
        out += text[pos];
        pos++;
      }
    }
    throw new AriVerificationError(
      "malformed_token",
      "unterminated JSON string",
      errorStatus,
    );
  }

  function parseNumber(): ParsedJsonNumber {
    const start = pos;
    if (pos < len && text.charCodeAt(pos) === 0x2d) {
      pos++;
    }
    if (pos >= len) {
      throw new AriVerificationError(
        "malformed_token",
        "invalid JSON number",
        errorStatus,
      );
    }
    const firstDigit = text.charCodeAt(pos);
    if (firstDigit === 0x30) {
      pos++;
      if (
        pos < len &&
        text.charCodeAt(pos) >= 0x30 &&
        text.charCodeAt(pos) <= 0x39
      ) {
        throw new AriVerificationError(
          "malformed_token",
          "leading zero in JSON number",
          errorStatus,
        );
      }
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      pos++;
      while (
        pos < len &&
        text.charCodeAt(pos) >= 0x30 &&
        text.charCodeAt(pos) <= 0x39
      ) {
        pos++;
      }
    } else {
      throw new AriVerificationError(
        "malformed_token",
        "invalid JSON number",
        errorStatus,
      );
    }

    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      pos++;
      const fracStart = pos;
      while (
        pos < len &&
        text.charCodeAt(pos) >= 0x30 &&
        text.charCodeAt(pos) <= 0x39
      ) {
        pos++;
      }
      if (pos === fracStart) {
        throw new AriVerificationError(
          "malformed_token",
          "invalid fractional JSON number",
          errorStatus,
        );
      }
    }

    if (
      pos < len &&
      (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)
    ) {
      pos++;
      if (
        pos < len &&
        (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)
      ) {
        pos++;
      }
      const expStart = pos;
      while (
        pos < len &&
        text.charCodeAt(pos) >= 0x30 &&
        text.charCodeAt(pos) <= 0x39
      ) {
        pos++;
      }
      if (pos === expStart) {
        throw new AriVerificationError(
          "malformed_token",
          "invalid exponent in JSON number",
          errorStatus,
        );
      }
    }

    return { kind: "number", raw: text.slice(start, pos) };
  }

  function parseScalarValue(key: string): ParsedJsonScalar {
    if (pos >= len) {
      throw new AriVerificationError(
        "malformed_token",
        `missing value for claim "${key}"`,
        errorStatus,
      );
    }
    const ch = text.charCodeAt(pos);
    if (ch === 0x22) {
      return parseString();
    }
    if (ch === 0x7b || ch === 0x5b) {
      throw new AriVerificationError(
        "invalid_claim",
        `claim "${key}" must be a scalar value`,
        errorStatus,
      );
    }
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      throw new AriVerificationError(
        "invalid_claim",
        `claim "${key}" must not be null`,
        errorStatus,
      );
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    throw new AriVerificationError(
      "malformed_token",
      `invalid JSON value for claim "${key}"`,
      errorStatus,
    );
  }

  skipWhitespace();
  if (pos >= len || text.charCodeAt(pos) !== 0x7b) {
    throw new AriVerificationError(
      "malformed_token",
      "payload must be a JSON object",
      errorStatus,
    );
  }
  pos++; // skip '{'
  skipWhitespace();

  if (pos < len && text.charCodeAt(pos) === 0x7d) {
    pos++; // empty object '{}'
  } else {
    while (true) {
      skipWhitespace();
      const key = parseString();
      if (fields.has(key)) {
        throw new AriVerificationError(
          "duplicate_claim",
          `duplicate JSON key "${key}"`,
          errorStatus,
        );
      }
      if (!allowedSet.has(key)) {
        throw new AriVerificationError(
          "unknown_claim",
          `unknown JSON key "${key}"`,
          errorStatus,
        );
      }
      skipWhitespace();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new AriVerificationError(
          "malformed_token",
          `expected ':' after key "${key}"`,
          errorStatus,
        );
      }
      pos++; // skip ':'
      skipWhitespace();
      const value = parseScalarValue(key);
      fields.set(key, value);
      skipWhitespace();
      if (pos >= len) {
        throw new AriVerificationError(
          "malformed_token",
          "unterminated JSON object",
          errorStatus,
        );
      }
      const next = text.charCodeAt(pos);
      if (next === 0x2c) {
        pos++; // skip ','
        continue;
      }
      if (next === 0x7d) {
        pos++; // skip '}'
        break;
      }
      throw new AriVerificationError(
        "malformed_token",
        "expected ',' or '}' in JSON object",
        errorStatus,
      );
    }
  }

  skipWhitespace();
  if (pos !== len) {
    throw new AriVerificationError(
      "malformed_token",
      "trailing data after JSON object",
      errorStatus,
    );
  }

  for (const key of requiredKeys) {
    if (!fields.has(key)) {
      throw new AriVerificationError(
        "missing_claim",
        `missing required claim "${key}"`,
        errorStatus,
      );
    }
  }

  return fields;
}

function requireStringField(
  fields: Map<string, ParsedJsonScalar>,
  key: string,
  errorStatus = 403,
): string {
  const val = fields.get(key);
  if (typeof val !== "string") {
    throw new AriVerificationError(
      "invalid_claim",
      `claim "${key}" must be a string`,
      errorStatus,
    );
  }
  return val;
}

function requireSafePositiveIntField(
  fields: Map<string, ParsedJsonScalar>,
  key: string,
  errorStatus = 403,
): number {
  const val = fields.get(key);
  if (typeof val !== "object" || val === null || val.kind !== "number") {
    throw new AriVerificationError(
      "invalid_claim",
      `claim "${key}" must be an integer`,
      errorStatus,
    );
  }
  if (!POSITIVE_INT_RE.test(val.raw)) {
    throw new AriVerificationError(
      "invalid_claim",
      `claim "${key}" must be a base-10 non-negative integer`,
      errorStatus,
    );
  }
  const big = BigInt(val.raw);
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new AriVerificationError(
      "invalid_claim",
      `claim "${key}" exceeds safe integer range`,
      errorStatus,
    );
  }
  return Number(big);
}

/**
 * Reads a regular file safely, rejecting symlinks along any path component
 * as well as at the leaf (using O_NOFOLLOW) and rejecting non-regular or
 * oversized files.
 */
export function readRegularNoSymlinkFile(
  filePath: string,
  maxBytes: number,
): Buffer {
  if (
    typeof filePath !== "string" ||
    filePath.trim().length === 0 ||
    filePath.includes("\0")
  ) {
    throw new AriVerificationError(
      "invalid_config",
      "invalid file path",
      500,
    );
  }
  if (filePath.endsWith(path.sep)) {
    throw new AriVerificationError(
      "invalid_config",
      "file path must not reference a directory",
      500,
    );
  }
  if (filePath.split(/[\\/]/).includes("..")) {
    throw new AriVerificationError(
      "invalid_config",
      "file path must not contain traversal segments",
      500,
    );
  }

  const resolvedPath = path.isAbsolute(filePath)
    ? filePath
    : path.resolve(process.cwd(), filePath);

  // Reject any symlink component in the path.
  const parts = resolvedPath.split(path.sep).filter((p) => p.length > 0);
  let cursor = path.sep;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      throw new AriVerificationError(
        "invalid_config",
        `cannot stat path "${filePath}": ${(err as Error).message}`,
        500,
      );
    }
    if (st.isSymbolicLink()) {
      throw new AriVerificationError(
        "symlink_forbidden",
        `symlink path is forbidden: ${cursor}`,
        500,
      );
    }
  }

  let fd: number;
  try {
    const flags =
      fs.constants.O_RDONLY |
      fs.constants.O_NOFOLLOW |
      (fs.constants.O_NONBLOCK ?? 0);
    fd = fs.openSync(resolvedPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new AriVerificationError(
        "symlink_forbidden",
        `symlink path is forbidden: ${filePath}`,
        500,
      );
    }
    throw new AriVerificationError(
      "invalid_config",
      `cannot open file "${filePath}": ${(err as Error).message}`,
      500,
    );
  }

  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new AriVerificationError(
        "invalid_config",
        `path is not a regular file: ${filePath}`,
        500,
      );
    }
    if (stat.size > maxBytes) {
      throw new AriVerificationError(
        "invalid_config",
        `file exceeds maximum size (${maxBytes} bytes): ${filePath}`,
        500,
      );
    }

    const chunks: Buffer[] = [];
    let total = 0;
    const chunkSize = Math.min(8192, maxBytes + 1);
    while (true) {
      const buf = Buffer.allocUnsafe(chunkSize);
      const bytesRead = fs.readSync(fd, buf, 0, chunkSize, null);
      if (bytesRead === 0) {
        break;
      }
      total += bytesRead;
      if (total > maxBytes) {
        throw new AriVerificationError(
          "invalid_config",
          `file exceeds maximum size (${maxBytes} bytes): ${filePath}`,
          500,
        );
      }
      chunks.push(buf.subarray(0, bytesRead));
    }
    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Parses a single SPKI PEM-encoded Ed25519 public key, strictly rejecting
 * non-Ed25519 keys, private keys, multiple PEM blocks, trailing data, and
 * all-zero keys.
 */
export function parseEd25519PublicKeyPEM(pemInput: string | Buffer): KeyObject {
  let pemText: string;
  if (typeof pemInput === "string") {
    pemText = pemInput;
  } else {
    try {
      pemText = UTF8_FATAL_DECODER.decode(pemInput);
    } catch {
      throw new AriVerificationError(
        "invalid_key",
        "public key PEM is not valid UTF-8",
        500,
      );
    }
  }

  const singleBlockMatch =
    /^\s*-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----\s*$/.exec(
      pemText,
    );
  if (!singleBlockMatch) {
    throw new AriVerificationError(
      "invalid_key",
      "expected a single SPKI PUBLIC KEY PEM block",
      500,
    );
  }

  let keyObj: KeyObject;
  try {
    keyObj = crypto.createPublicKey({
      key: pemText,
      format: "pem",
      type: "spki",
    });
  } catch (err) {
    throw new AriVerificationError(
      "invalid_key",
      `failed to parse SPKI public key: ${(err as Error).message}`,
      500,
    );
  }

  if (keyObj.type !== "public" || keyObj.asymmetricKeyType !== "ed25519") {
    throw new AriVerificationError(
      "invalid_key",
      `SPKI key must be Ed25519, got ${keyObj.asymmetricKeyType ?? keyObj.type}`,
      500,
    );
  }

  const der = keyObj.export({ format: "der", type: "spki" });
  if (
    der.length !== ED25519_SPKI_DER_PREFIX.length + 32 ||
    !der.subarray(0, ED25519_SPKI_DER_PREFIX.length).equals(ED25519_SPKI_DER_PREFIX)
  ) {
    throw new AriVerificationError(
      "invalid_key",
      "invalid Ed25519 SPKI DER encoding",
      500,
    );
  }
  const rawPub = der.subarray(ED25519_SPKI_DER_PREFIX.length);
  if (isAllZero(rawPub)) {
    throw new AriVerificationError(
      "invalid_key",
      "Ed25519 public key must not be all zeros",
      500,
    );
  }

  return keyObj;
}

export function loadEd25519PublicKeyFile(
  publicKeyPath = DEFAULT_PUBLIC_KEY_PATH,
): KeyObject {
  const raw = readRegularNoSymlinkFile(publicKeyPath, MAX_PUBLIC_KEY_FILE_BYTES);
  return parseEd25519PublicKeyPEM(raw);
}

function validatePublicOrigin(origin: string): string {
  if (origin.trim() !== origin || origin.length === 0) {
    throw new AriVerificationError(
      "invalid_config",
      "public_origin must be a non-empty https://<host> origin",
      500,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new AriVerificationError(
      "invalid_config",
      "public_origin is not a valid URL",
      500,
    );
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.host.length === 0 ||
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    (parsed.pathname !== "/" && parsed.pathname !== "") ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0 ||
    origin !== `https://${parsed.host}`
  ) {
    throw new AriVerificationError(
      "invalid_config",
      "public_origin must be a clean https://<host> origin",
      500,
    );
  }
  const normalizedHostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (
    normalizedHostname === "localhost" ||
    normalizedHostname.endsWith(".localhost")
  ) {
    throw new AriVerificationError(
      "invalid_config",
      "public_origin must not use localhost",
      500,
    );
  }
  return origin;
}

export function parseSandboxConfig(rawBytes: Uint8Array | string): SandboxConfig {
  const bytes =
    typeof rawBytes === "string" ? Buffer.from(rawBytes, "utf8") : rawBytes;
  const fields = parseStrictFlatJsonObject(
    bytes,
    SANDBOX_ALLOWED_KEYS,
    SANDBOX_REQUIRED_KEYS,
    500,
  );

  const sandbox_id = requireStringField(fields, "sandbox_id", 500);
  if (!isSafeIdentifier(sandbox_id, 48)) {
    throw new AriVerificationError(
      "invalid_config",
      "sandbox.json sandbox_id is invalid",
      500,
    );
  }

  const owner_principal = requireStringField(fields, "owner_principal", 500);
  if (!PRINCIPAL_RE.test(owner_principal)) {
    throw new AriVerificationError(
      "invalid_config",
      "sandbox.json owner_principal must match ^human:[0-9a-f]{64}$",
      500,
    );
  }

  const owner_username = requireStringField(fields, "owner_username", 500);
  if (!isSafeClaimString(owner_username, 64)) {
    throw new AriVerificationError(
      "invalid_config",
      "sandbox.json owner_username is invalid",
      500,
    );
  }

  const public_origin = validatePublicOrigin(
    requireStringField(fields, "public_origin", 500),
  );

  let admin_only = false;
  if (fields.has("admin_only")) {
    const rawAdminOnly = fields.get("admin_only");
    if (typeof rawAdminOnly !== "boolean") {
      throw new AriVerificationError(
        "invalid_config",
        "sandbox.json admin_only must be a boolean",
        500,
      );
    }
    admin_only = rawAdminOnly;
  }

  return {
    sandbox_id,
    owner_principal,
    owner_username,
    public_origin,
    admin_only,
  };
}

export function loadSandboxConfigFile(
  sandboxConfigPath = DEFAULT_SANDBOX_CONFIG_PATH,
): SandboxConfig {
  const raw = readRegularNoSymlinkFile(
    sandboxConfigPath,
    MAX_SANDBOX_CONFIG_FILE_BYTES,
  );
  return parseSandboxConfig(raw);
}

interface ReplayEntry {
  jti: string;
  expiresAtMs: number;
  heapIndex: number;
}

/**
 * Bounded, fail-closed single-use JTI replay cache with min-heap expiry pruning.
 * Expired entries are pruned before rejecting saturation (HTTP 503).
 * Live unexpired entries are NEVER evicted.
 */
export class ReplayCache {
  private readonly maxCapacity: number;
  private readonly nowFn: () => number;
  private readonly entries: Map<string, ReplayEntry>;
  private readonly heap: ReplayEntry[];

  constructor(
    capacity = DEFAULT_REPLAY_CAPACITY,
    now: () => number = () => Date.now(),
  ) {
    if (!Number.isInteger(capacity) || capacity <= 0) {
      throw new AriVerificationError(
        "invalid_config",
        "replay cache capacity must be a positive integer",
        500,
      );
    }
    this.maxCapacity = capacity;
    this.nowFn = now;
    this.entries = new Map<string, ReplayEntry>();
    this.heap = [];
  }

  capacity(): number {
    return this.maxCapacity;
  }

  size(): number {
    this.pruneInternal(this.nowFn());
    return this.entries.size;
  }

  contains(jti: string): boolean {
    if (jti.length === 0) {
      return false;
    }
    const existing = this.entries.get(jti);
    if (!existing) {
      return false;
    }
    return this.nowFn() < existing.expiresAtMs;
  }

  prune(): number {
    return this.pruneInternal(this.nowFn());
  }

  checkAndRecord(jti: string, expiresAtMs: number): void {
    if (jti.length === 0) {
      throw new AriVerificationError("invalid_claim", "empty jti", 403);
    }
    if (!Number.isFinite(expiresAtMs)) {
      throw new AriVerificationError("invalid_claim", "invalid expiry", 403);
    }

    const nowMs = this.nowFn();
    if (expiresAtMs <= nowMs) {
      throw new AriVerificationError("token_expired", "token exp elapsed", 403);
    }

    const existing = this.entries.get(jti);
    if (existing !== undefined) {
      if (nowMs < existing.expiresAtMs) {
        throw new AriVerificationError(
          "replay_detected",
          "jti replay detected",
          403,
        );
      }
      this.removeAt(existing.heapIndex);
      this.entries.delete(jti);
    }

    if (this.entries.size >= this.maxCapacity) {
      this.pruneInternal(nowMs);
      if (this.entries.size >= this.maxCapacity) {
        throw new AriVerificationError(
          "replay_cache_full",
          "jti replay cache saturated",
          503,
        );
      }
    }

    const entry: ReplayEntry = {
      jti,
      expiresAtMs,
      heapIndex: this.heap.length,
    };
    this.entries.set(jti, entry);
    this.heap.push(entry);
    this.siftUp(entry.heapIndex);
  }

  private pruneInternal(nowMs: number): number {
    let pruned = 0;
    while (this.heap.length > 0 && nowMs >= this.heap[0].expiresAtMs) {
      const expired = this.removeAt(0);
      this.entries.delete(expired.jti);
      pruned++;
    }
    return pruned;
  }

  private swap(i: number, j: number): void {
    const tmp = this.heap[i];
    this.heap[i] = this.heap[j];
    this.heap[j] = tmp;
    this.heap[i].heapIndex = i;
    this.heap[j].heapIndex = j;
  }

  private siftUp(index: number): void {
    let i = index;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (this.heap[i].expiresAtMs >= this.heap[parent].expiresAtMs) {
        break;
      }
      this.swap(i, parent);
      i = parent;
    }
  }

  private siftDown(index: number): void {
    let i = index;
    const n = this.heap.length;
    while (true) {
      const left = 2 * i + 1;
      const right = left + 1;
      let smallest = i;
      if (left < n && this.heap[left].expiresAtMs < this.heap[smallest].expiresAtMs) {
        smallest = left;
      }
      if (right < n && this.heap[right].expiresAtMs < this.heap[smallest].expiresAtMs) {
        smallest = right;
      }
      if (smallest === i) {
        break;
      }
      this.swap(i, smallest);
      i = smallest;
    }
  }

  private removeAt(index: number): ReplayEntry {
    const lastIdx = this.heap.length - 1;
    const removed = this.heap[index];
    if (index !== lastIdx) {
      const last = this.heap[lastIdx];
      this.heap[index] = last;
      last.heapIndex = index;
      this.heap.pop();
      this.siftDown(index);
      this.siftUp(last.heapIndex);
    } else {
      this.heap.pop();
    }
    removed.heapIndex = -1;
    return removed;
  }
}

function splitAri1Token(token: string): {
  signingInput: string;
  payloadB64: string;
  sigB64: string;
} {
  const firstDot = token.indexOf(".");
  if (firstDot <= 0) {
    throw new AriVerificationError(
      "malformed_token",
      "missing prefix delimiter",
      403,
    );
  }
  if (token.slice(0, firstDot) !== ARI1_PREFIX) {
    throw new AriVerificationError(
      "malformed_token",
      "unexpected token prefix",
      403,
    );
  }
  const rest = token.slice(firstDot + 1);
  const secondDot = rest.indexOf(".");
  if (secondDot <= 0 || secondDot === rest.length - 1) {
    throw new AriVerificationError(
      "malformed_token",
      "invalid segment structure",
      403,
    );
  }
  const payloadB64 = rest.slice(0, secondDot);
  const sigB64 = rest.slice(secondDot + 1);
  if (sigB64.includes(".")) {
    throw new AriVerificationError(
      "malformed_token",
      "unexpected extra segment",
      403,
    );
  }
  const signingInput = token.slice(0, firstDot + 1 + secondDot);
  return { signingInput, payloadB64, sigB64 };
}

function parseAri1Claims(payloadBytes: Buffer, maxTtlSeconds: number): Ari1Claims {
  const fields = parseStrictFlatJsonObject(
    payloadBytes,
    ARI1_REQUIRED_CLAIMS,
    ARI1_REQUIRED_CLAIMS,
    403,
  );

  const v = requireSafePositiveIntField(fields, "v", 403);
  if (v !== ARI1_VERSION) {
    throw new AriVerificationError(
      "invalid_claim",
      `v must be ${ARI1_VERSION}`,
      403,
    );
  }

  const sandbox_id = requireStringField(fields, "sandbox_id", 403);
  if (!isSafeIdentifier(sandbox_id, 48)) {
    throw new AriVerificationError("invalid_claim", "invalid sandbox_id", 403);
  }

  const sub = requireStringField(fields, "sub", 403);
  if (!isSafeClaimString(sub, 256)) {
    throw new AriVerificationError("invalid_claim", "invalid sub", 403);
  }

  const username = requireStringField(fields, "username", 403);
  if (!isSafeClaimString(username, 64)) {
    throw new AriVerificationError("invalid_claim", "invalid username", 403);
  }

  const role = requireStringField(fields, "role", 403);
  if (!isValidRole(role)) {
    throw new AriVerificationError(
      "invalid_claim",
      "role must be member or admin",
      403,
    );
  }

  const iat = requireSafePositiveIntField(fields, "iat", 403);
  const exp = requireSafePositiveIntField(fields, "exp", 403);
  if (iat <= 0 || exp <= iat || exp > MAX_UNIX_TIMESTAMP) {
    throw new AriVerificationError(
      "invalid_claim",
      "exp must be strictly greater than positive iat and within valid timestamp range",
      403,
    );
  }
  if (exp - iat > maxTtlSeconds) {
    throw new AriVerificationError(
      "invalid_claim",
      `ttl ${exp - iat}s exceeds max ${maxTtlSeconds}s`,
      403,
    );
  }

  const jti = requireStringField(fields, "jti", 403);
  if (!LOWER_HEX_32_RE.test(jti)) {
    throw new AriVerificationError(
      "invalid_claim",
      "jti must be 32 lowercase hex chars",
      403,
    );
  }

  return { v, sandbox_id, sub, username, role, iat, exp, jti };
}

/**
 * Verifies Ed25519-signed ari1 assertions with strict parity to Go's
 * internal/crypto/ari.go implementation.
 */
export class Ari1Verifier {
  private readonly publicKey: KeyObject;
  private readonly defaultSandboxId: string;
  private readonly maxTtlSeconds: number;
  private readonly maxClockSkewSeconds: number;
  private readonly replayCache: ReplayCache;
  private readonly nowFn: () => number;

  constructor(cfg: Ari1VerifierConfig) {
    if (
      !cfg.publicKey ||
      cfg.publicKey.type !== "public" ||
      cfg.publicKey.asymmetricKeyType !== "ed25519"
    ) {
      throw new AriVerificationError(
        "invalid_key",
        "ari1 verifier requires a valid Ed25519 public key",
        500,
      );
    }
    const der = cfg.publicKey.export({ format: "der", type: "spki" });
    if (
      der.length !== ED25519_SPKI_DER_PREFIX.length + 32 ||
      isAllZero(der.subarray(ED25519_SPKI_DER_PREFIX.length))
    ) {
      throw new AriVerificationError(
        "invalid_key",
        "ari1 verifier requires a non-zero Ed25519 public key",
        500,
      );
    }

    const defaultSandboxId = cfg.sandboxId ?? "";
    if (defaultSandboxId !== "" && !isSafeIdentifier(defaultSandboxId, 48)) {
      throw new AriVerificationError(
        "invalid_config",
        "invalid default sandbox_id",
        500,
      );
    }

    const maxTtlSeconds = cfg.maxTtlSeconds ?? MAX_ARI1_TTL_SECONDS;
    if (
      !Number.isInteger(maxTtlSeconds) ||
      maxTtlSeconds < 1 ||
      maxTtlSeconds > MAX_ARI1_TTL_SECONDS
    ) {
      throw new AriVerificationError(
        "invalid_config",
        `ari1 max TTL must be whole seconds in [1, ${MAX_ARI1_TTL_SECONDS}]`,
        500,
      );
    }

    const maxClockSkewSeconds =
      cfg.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS;
    if (
      !Number.isInteger(maxClockSkewSeconds) ||
      maxClockSkewSeconds < 0 ||
      maxClockSkewSeconds > MAX_ALLOWED_CLOCK_SKEW_SECONDS
    ) {
      throw new AriVerificationError(
        "invalid_config",
        `ari1 max clock skew must be whole seconds in [0, ${MAX_ALLOWED_CLOCK_SKEW_SECONDS}]`,
        500,
      );
    }

    this.publicKey = cfg.publicKey;
    this.defaultSandboxId = defaultSandboxId;
    this.maxTtlSeconds = maxTtlSeconds;
    this.maxClockSkewSeconds = maxClockSkewSeconds;
    this.nowFn = cfg.now ?? (() => Date.now());
    this.replayCache =
      cfg.replayCache ?? new ReplayCache(DEFAULT_REPLAY_CAPACITY, this.nowFn);
  }

  verify(token: string, expectedSandboxId?: string): Ari1Claims {
    const sandboxId = this.resolveExpectedSandboxId(expectedSandboxId);

    if (typeof token !== "string" || token.length === 0) {
      throw new AriVerificationError("malformed_token", "empty token", 403);
    }
    const byteLen = Buffer.byteLength(token, "utf8");
    if (byteLen > MAX_ARI1_TOKEN_BYTES) {
      throw new AriVerificationError(
        "token_too_large",
        `token size ${byteLen} exceeds max ${MAX_ARI1_TOKEN_BYTES}`,
        403,
      );
    }

    const { signingInput, payloadB64, sigB64 } = splitAri1Token(token);

    if (sigB64.length !== ED25519_SIG_B64_LEN) {
      throw new AriVerificationError(
        "invalid_signature",
        "invalid ed25519 signature length",
        403,
      );
    }
    let sigBytes: Buffer;
    try {
      sigBytes = decodeStrictBase64URL(sigB64);
    } catch {
      throw new AriVerificationError(
        "invalid_signature",
        "invalid ed25519 signature encoding",
        403,
      );
    }
    if (sigBytes.length !== ED25519_SIG_BYTES) {
      throw new AriVerificationError(
        "invalid_signature",
        "invalid ed25519 signature byte length",
        403,
      );
    }

    // Verify Ed25519 signature before decoding payload JSON or touching replay cache.
    const verified = crypto.verify(
      null,
      Buffer.from(signingInput, "utf8"),
      this.publicKey,
      sigBytes,
    );
    if (!verified) {
      throw new AriVerificationError(
        "invalid_signature",
        "ed25519 signature verification failed",
        403,
      );
    }

    const payloadBytes = decodeStrictBase64URL(payloadB64);
    const claims = parseAri1Claims(payloadBytes, this.maxTtlSeconds);

    if (!constantTimeStringEqual(claims.sandbox_id, sandboxId)) {
      throw new AriVerificationError(
        "claim_mismatch",
        "sandbox_id mismatch",
        403,
      );
    }

    const nowMs = this.nowFn();
    const skewMs = this.maxClockSkewSeconds * 1000;
    const iatMs = claims.iat * 1000;
    const expMs = claims.exp * 1000;

    if (iatMs > nowMs + skewMs) {
      throw new AriVerificationError(
        "token_not_yet_valid",
        "iat exceeds allowed clock skew",
        403,
      );
    }
    const retainUntilMs = expMs + skewMs;
    if (nowMs >= retainUntilMs) {
      throw new AriVerificationError(
        "token_expired",
        "token exp elapsed",
        403,
      );
    }

    // Record JTI only after every cryptographic, claim, binding, and temporal check passes.
    this.replayCache.checkAndRecord(claims.jti, retainUntilMs);

    return claims;
  }

  private resolveExpectedSandboxId(expectedSandboxId?: string): string {
    const provided = expectedSandboxId ?? "";
    if (this.defaultSandboxId !== "" && provided !== "") {
      if (!constantTimeStringEqual(this.defaultSandboxId, provided)) {
        throw new AriVerificationError(
          "invalid_config",
          "expected sandbox_id conflicts with verifier default",
          500,
        );
      }
      return this.defaultSandboxId;
    }
    const resolved = provided !== "" ? provided : this.defaultSandboxId;
    if (!isSafeIdentifier(resolved, 48)) {
      throw new AriVerificationError(
        "invalid_config",
        "missing or invalid expected sandbox_id",
        500,
      );
    }
    return resolved;
  }
}

/**
 * In-memory collaborator and invite store used for invite redemption and live
 * collaborator access lookups. Uses constant-time token comparison and supports
 * single-use or bounded-use expiring invites.
 */
export class InMemoryAccessStore implements AccessStore {
  private readonly sandboxId: string;
  private readonly nowFn: () => number;
  private readonly collaborators: Map<string, CollaboratorRecord>;
  private readonly invites: InviteRecord[];

  constructor(sandboxId: string, now: () => number = () => Date.now()) {
    this.sandboxId = sandboxId;
    this.nowFn = now;
    this.collaborators = new Map<string, CollaboratorRecord>();
    this.invites = [];
  }

  createInvite(options: InviteCreateOptions = {}): InviteRecord {
    const token =
      options.token ?? crypto.randomBytes(24).toString("base64url");
    if (!isSafeInviteToken(token)) {
      throw new AriVerificationError(
        "invalid_config",
        "invalid invite token format",
        500,
      );
    }
    const role: AriRole = options.role ?? "member";
    if (!isValidRole(role)) {
      throw new AriVerificationError(
        "invalid_config",
        "invite role must be member or admin",
        500,
      );
    }
    const maxUses = options.maxUses ?? 1;
    if (!Number.isInteger(maxUses) || maxUses < 1) {
      throw new AriVerificationError(
        "invalid_config",
        "invite maxUses must be a positive integer",
        500,
      );
    }
    let expiresAtMs: number | null = null;
    if (options.expiresAtMs !== undefined) {
      if (
        typeof options.expiresAtMs !== "number" ||
        !Number.isFinite(options.expiresAtMs)
      ) {
        throw new AriVerificationError(
          "invalid_config",
          "invite expiresAtMs must be a finite timestamp",
          500,
        );
      }
      expiresAtMs = options.expiresAtMs;
    }
    const record: InviteRecord = {
      token,
      sandbox_id: this.sandboxId,
      role,
      expires_at_ms: expiresAtMs,
      max_uses: maxUses,
      uses: 0,
    };
    this.invites.push(record);
    return { ...record };
  }

  addCollaborator(
    sub: string,
    role: AriRole = "member",
    username = "collaborator",
  ): void {
    this.collaborators.set(sub, {
      sub,
      role,
      username,
      redeemed_at_ms: this.nowFn(),
    });
  }

  revokeCollaborator(sub: string): boolean {
    return this.collaborators.delete(sub);
  }

  hasCollaborator(sub: string): boolean {
    return this.collaborators.has(sub);
  }

  getCollaboratorRole(sub: string): AriRole | null {
    const rec = this.collaborators.get(sub);
    return rec ? rec.role : null;
  }

  listCollaborators(): CollaboratorRecord[] {
    return Array.from(this.collaborators.values(), (rec) => ({ ...rec }));
  }

  listInvites(): InviteRecord[] {
    return this.invites.map((inv) => ({ ...inv }));
  }

  redeemInvite(token: string, claims: Ari1Claims): InviteRedemptionResult {
    if (!isSafeInviteToken(token)) {
      return { ok: false, error: "invalid invite token" };
    }
    if (!constantTimeStringEqual(claims.sandbox_id, this.sandboxId)) {
      return { ok: false, error: "invite sandbox mismatch" };
    }

    // Scan all invite records with constant-time token comparison.
    let matched: InviteRecord | null = null;
    for (const inv of this.invites) {
      if (constantTimeStringEqual(inv.token, token)) {
        matched = inv;
      }
    }
    if (!matched) {
      return { ok: false, error: "unknown invite token" };
    }

    const nowMs = this.nowFn();
    if (matched.expires_at_ms !== null && nowMs >= matched.expires_at_ms) {
      return { ok: false, error: "invite token expired" };
    }
    if (matched.uses >= matched.max_uses) {
      return { ok: false, error: "invite token already redeemed" };
    }

    matched.uses += 1;
    this.collaborators.set(claims.sub, {
      sub: claims.sub,
      role: matched.role,
      username: claims.username,
      redeemed_at_ms: nowMs,
    });
    return { ok: true, role: matched.role };
  }
}

interface PersistedAccessStoreV1 {
  v: 1;
  sandbox_id: string;
  collaborators: CollaboratorRecord[];
  invites: InviteRecord[];
}

function validateFilePathSyntax(filePath: string): string {
  if (
    typeof filePath !== "string" ||
    filePath.trim().length === 0 ||
    filePath.includes("\0")
  ) {
    throw new AriVerificationError(
      "invalid_config",
      "invalid file path",
      500,
    );
  }
  if (filePath.endsWith(path.sep)) {
    throw new AriVerificationError(
      "invalid_config",
      "file path must not reference a directory",
      500,
    );
  }
  if (filePath.split(/[\\/]/).includes("..")) {
    throw new AriVerificationError(
      "invalid_config",
      "file path must not contain traversal segments",
      500,
    );
  }
  return path.isAbsolute(filePath)
    ? filePath
    : path.resolve(process.cwd(), filePath);
}

function assertNoSymlinkPath(
  filePath: string,
  allowMissing: boolean,
): { resolvedPath: string; exists: boolean } {
  const resolvedPath = validateFilePathSyntax(filePath);
  const parts = resolvedPath.split(path.sep).filter((p) => p.length > 0);
  let cursor = path.sep;
  for (let i = 0; i < parts.length; i++) {
    cursor = path.join(cursor, parts[i]);
    const isLeaf = i === parts.length - 1;
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" && allowMissing) {
        return { resolvedPath, exists: false };
      }
      throw new AriVerificationError(
        "invalid_config",
        `cannot stat path "${filePath}": ${(err as Error).message}`,
        500,
      );
    }
    if (st.isSymbolicLink()) {
      throw new AriVerificationError(
        "symlink_forbidden",
        `symlink path is forbidden: ${cursor}`,
        500,
      );
    }
    if (isLeaf) {
      if (!st.isFile()) {
        throw new AriVerificationError(
          "invalid_config",
          `path is not a regular file: ${filePath}`,
          500,
        );
      }
    } else if (!st.isDirectory()) {
      throw new AriVerificationError(
        "invalid_config",
        `ancestor path is not a directory: ${cursor}`,
        500,
      );
    }
  }
  return { resolvedPath, exists: true };
}

function ensureParentDirNoSymlinks(resolvedFilePath: string): void {
  const dir = path.dirname(resolvedFilePath);
  const parts = dir.split(path.sep).filter((p) => p.length > 0);
  let cursor = path.sep;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    let st: fs.Stats | null = null;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") {
        throw new AriVerificationError(
          "invalid_config",
          `cannot stat directory "${cursor}": ${(err as Error).message}`,
          500,
        );
      }
    }
    if (st === null) {
      try {
        fs.mkdirSync(cursor, { mode: 0o700 });
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== "EEXIST") {
          throw new AriVerificationError(
            "invalid_config",
            `cannot create directory "${cursor}": ${(err as Error).message}`,
            500,
          );
        }
      }
      st = fs.lstatSync(cursor);
    }
    if (st.isSymbolicLink()) {
      throw new AriVerificationError(
        "symlink_forbidden",
        `symlink path is forbidden: ${cursor}`,
        500,
      );
    }
    if (!st.isDirectory()) {
      throw new AriVerificationError(
        "invalid_config",
        `ancestor path is not a directory: ${cursor}`,
        500,
      );
    }
  }
}

function writeRegularFileAtomicNoSymlink(
  filePath: string,
  data: Buffer,
  mode = 0o600,
): void {
  const { resolvedPath } = assertNoSymlinkPath(filePath, true);
  ensureParentDirNoSymlinks(resolvedPath);

  // Re-verify target leaf is not a symlink or non-regular file if it exists.
  assertNoSymlinkPath(resolvedPath, true);

  const dir = path.dirname(resolvedPath);
  const tmpName = `.${path.basename(resolvedPath)}.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`;
  const tmpPath = path.join(dir, tmpName);

  let fd: number | null = null;
  let renamed = false;
  try {
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_NOFOLLOW;
    fd = fs.openSync(tmpPath, flags, mode);
    let offset = 0;
    while (offset < data.length) {
      const written = fs.writeSync(fd, data, offset, data.length - offset);
      if (written <= 0) {
        throw new Error("short write while persisting file");
      }
      offset += written;
    }
    fs.fchmodSync(fd, mode);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    // Re-check destination right before rename to narrow TOCTOU window.
    assertNoSymlinkPath(resolvedPath, true);
    fs.renameSync(tmpPath, resolvedPath);
    renamed = true;

    // Best-effort parent directory fsync for crash durability.
    let dirFd: number | null = null;
    try {
      dirFd = fs.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      fs.fsyncSync(dirFd);
    } catch {
      // Ignore filesystems that do not support fsync on directory descriptors.
    } finally {
      if (dirFd !== null) {
        try {
          fs.closeSync(dirFd);
        } catch {
          // Ignore close errors.
        }
      }
    }
  } catch (err) {
    if (err instanceof AriVerificationError) {
      throw err;
    }
    throw new AriVerificationError(
      "invalid_config",
      `failed to persist file "${filePath}": ${(err as Error).message}`,
      500,
    );
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup errors.
      }
    }
  }
}

/**
 * Symlink-safe, file-backed collaborator and invite store persisted atomically
 * (temp file + mode 0600 + fsync + rename) with expiry pruning so collaborators
 * and active invites survive plugin restarts.
 */
export class FileAccessStore implements AccessStore {
  readonly filePath: string;
  private readonly sandboxId: string;
  private readonly nowFn: () => number;
  private readonly collaborators: Map<string, CollaboratorRecord>;
  private readonly invites: InviteRecord[];

  constructor(
    sandboxId: string,
    filePath = DEFAULT_ACCESS_STORE_PATH,
    now: () => number = () => Date.now(),
  ) {
    if (!isSafeIdentifier(sandboxId, 48)) {
      throw new AriVerificationError(
        "invalid_config",
        "invalid sandbox_id for FileAccessStore",
        500,
      );
    }
    this.sandboxId = sandboxId;
    this.filePath = validateFilePathSyntax(filePath);
    this.nowFn = now;
    this.collaborators = new Map<string, CollaboratorRecord>();
    this.invites = [];
    this.loadFromDisk();
  }

  private snapshotState(): {
    collaborators: Map<string, CollaboratorRecord>;
    invites: InviteRecord[];
  } {
    const collaborators = new Map<string, CollaboratorRecord>();
    for (const [k, v] of this.collaborators.entries()) {
      collaborators.set(k, { ...v });
    }
    const invites = this.invites.map((inv) => ({ ...inv }));
    return { collaborators, invites };
  }

  private restoreState(snapshot: {
    collaborators: Map<string, CollaboratorRecord>;
    invites: InviteRecord[];
  }): void {
    this.collaborators.clear();
    for (const [k, v] of snapshot.collaborators.entries()) {
      this.collaborators.set(k, v);
    }
    this.invites.length = 0;
    this.invites.push(...snapshot.invites);
  }

  private runWithPersistRollback<T>(fn: () => { value: T; dirty: boolean }): T {
    const snapshot = this.snapshotState();
    try {
      const { value, dirty } = fn();
      if (dirty) {
        this.persist();
      }
      return value;
    } catch (err) {
      this.restoreState(snapshot);
      throw err;
    }
  }

  createInvite(options: InviteCreateOptions = {}): InviteRecord {
    const token =
      options.token ?? crypto.randomBytes(24).toString("base64url");
    if (!isSafeInviteToken(token)) {
      throw new AriVerificationError(
        "invalid_config",
        "invalid invite token format",
        500,
      );
    }
    const role: AriRole = options.role ?? "member";
    if (!isValidRole(role)) {
      throw new AriVerificationError(
        "invalid_config",
        "invite role must be member or admin",
        500,
      );
    }
    const maxUses = options.maxUses ?? 1;
    if (!Number.isInteger(maxUses) || maxUses < 1) {
      throw new AriVerificationError(
        "invalid_config",
        "invite maxUses must be a positive integer",
        500,
      );
    }
    let expiresAtMs: number | null = null;
    if (options.expiresAtMs !== undefined) {
      if (
        typeof options.expiresAtMs !== "number" ||
        !Number.isFinite(options.expiresAtMs)
      ) {
        throw new AriVerificationError(
          "invalid_config",
          "invite expiresAtMs must be a finite timestamp",
          500,
        );
      }
      expiresAtMs = options.expiresAtMs;
    }

    return this.runWithPersistRollback(() => {
      this.pruneExpiredInternal(this.nowFn());
      const record: InviteRecord = {
        token,
        sandbox_id: this.sandboxId,
        role,
        expires_at_ms: expiresAtMs,
        max_uses: maxUses,
        uses: 0,
      };
      this.invites.push(record);
      return { value: { ...record }, dirty: true };
    });
  }

  addCollaborator(
    sub: string,
    role: AriRole = "member",
    username = "collaborator",
  ): void {
    if (!isSafeClaimString(sub, 256) || !isValidRole(role) || !isSafeClaimString(username, 64)) {
      throw new AriVerificationError(
        "invalid_config",
        "invalid collaborator record",
        500,
      );
    }
    this.runWithPersistRollback(() => {
      const nowMs = this.nowFn();
      this.pruneExpiredInternal(nowMs);
      this.collaborators.set(sub, {
        sub,
        role,
        username,
        redeemed_at_ms: nowMs,
      });
      return { value: undefined, dirty: true };
    });
  }

  revokeCollaborator(sub: string): boolean {
    return this.runWithPersistRollback(() => {
      const deleted = this.collaborators.delete(sub);
      const pruned = this.pruneExpiredInternal(this.nowFn());
      return { value: deleted, dirty: deleted || pruned > 0 };
    });
  }

  hasCollaborator(sub: string): boolean {
    return this.collaborators.has(sub);
  }

  getCollaboratorRole(sub: string): AriRole | null {
    const rec = this.collaborators.get(sub);
    return rec ? rec.role : null;
  }

  listCollaborators(): CollaboratorRecord[] {
    return Array.from(this.collaborators.values(), (rec) => ({ ...rec }));
  }

  listInvites(): InviteRecord[] {
    this.pruneExpiredInternal(this.nowFn());
    return this.invites.map((inv) => ({ ...inv }));
  }

  pruneExpired(): number {
    return this.runWithPersistRollback(() => {
      const pruned = this.pruneExpiredInternal(this.nowFn());
      return { value: pruned, dirty: pruned > 0 };
    });
  }

  redeemInvite(token: string, claims: Ari1Claims): InviteRedemptionResult {
    if (!isSafeInviteToken(token)) {
      return { ok: false, error: "invalid invite token" };
    }
    if (!constantTimeStringEqual(claims.sandbox_id, this.sandboxId)) {
      return { ok: false, error: "invite sandbox mismatch" };
    }

    return this.runWithPersistRollback(() => {
      const nowMs = this.nowFn();

      // Lookup before pruning so expired invites return "invite token expired"
      // consistently with InMemoryAccessStore.
      let matched: InviteRecord | null = null;
      for (const inv of this.invites) {
        if (constantTimeStringEqual(inv.token, token)) {
          matched = inv;
        }
      }

      if (!matched) {
        const pruned = this.pruneExpiredInternal(nowMs);
        return {
          value: { ok: false, error: "unknown invite token" },
          dirty: pruned > 0,
        };
      }

      if (matched.expires_at_ms !== null && nowMs >= matched.expires_at_ms) {
        const pruned = this.pruneExpiredInternal(nowMs);
        return {
          value: { ok: false, error: "invite token expired" },
          dirty: pruned > 0,
        };
      }

      if (matched.uses >= matched.max_uses) {
        const pruned = this.pruneExpiredInternal(nowMs);
        return {
          value: { ok: false, error: "invite token already redeemed" },
          dirty: pruned > 0,
        };
      }

      matched.uses += 1;
      this.collaborators.set(claims.sub, {
        sub: claims.sub,
        role: matched.role,
        username: claims.username,
        redeemed_at_ms: nowMs,
      });
      this.pruneExpiredInternal(nowMs);
      return {
        value: { ok: true, role: matched.role },
        dirty: true,
      };
    });
  }

  private pruneExpiredInternal(nowMs: number): number {
    let pruned = 0;
    for (let i = this.invites.length - 1; i >= 0; i--) {
      const inv = this.invites[i];
      if (inv.expires_at_ms !== null && nowMs >= inv.expires_at_ms) {
        this.invites.splice(i, 1);
        pruned++;
      }
    }
    return pruned;
  }

  private loadFromDisk(): void {
    const { exists } = assertNoSymlinkPath(this.filePath, true);
    if (!exists) {
      return;
    }
    const raw = readRegularNoSymlinkFile(
      this.filePath,
      MAX_ACCESS_STORE_FILE_BYTES,
    );
    let text: string;
    try {
      text = UTF8_FATAL_DECODER.decode(raw);
    } catch {
      throw new AriVerificationError(
        "invalid_config",
        "access store file is not valid UTF-8",
        500,
      );
    }
    if (text.length > 0 && text.charCodeAt(0) === 0xfeff) {
      throw new AriVerificationError(
        "invalid_config",
        "access store file must not start with UTF-8 BOM",
        500,
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      throw new AriVerificationError(
        "invalid_config",
        `access store JSON is malformed: ${(err as Error).message}`,
        500,
      );
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new AriVerificationError(
        "invalid_config",
        "access store root must be a JSON object",
        500,
      );
    }
    const obj = parsed as Record<string, unknown>;
    if (obj.v !== 1) {
      throw new AriVerificationError(
        "invalid_config",
        "unsupported access store version",
        500,
      );
    }
    if (
      typeof obj.sandbox_id !== "string" ||
      !constantTimeStringEqual(obj.sandbox_id, this.sandboxId)
    ) {
      throw new AriVerificationError(
        "invalid_config",
        "access store sandbox_id mismatch",
        500,
      );
    }
    if (!Array.isArray(obj.collaborators) || !Array.isArray(obj.invites)) {
      throw new AriVerificationError(
        "invalid_config",
        "access store collaborators and invites must be arrays",
        500,
      );
    }

    const nowMs = this.nowFn();
    for (const rawCollab of obj.collaborators) {
      if (typeof rawCollab !== "object" || rawCollab === null || Array.isArray(rawCollab)) {
        throw new AriVerificationError(
          "invalid_config",
          "invalid collaborator entry in access store",
          500,
        );
      }
      const rec = rawCollab as Record<string, unknown>;
      if (
        typeof rec.sub !== "string" ||
        !isSafeClaimString(rec.sub, 256) ||
        typeof rec.role !== "string" ||
        !isValidRole(rec.role) ||
        typeof rec.username !== "string" ||
        !isSafeClaimString(rec.username, 64) ||
        typeof rec.redeemed_at_ms !== "number" ||
        !Number.isFinite(rec.redeemed_at_ms)
      ) {
        throw new AriVerificationError(
          "invalid_config",
          "invalid collaborator fields in access store",
          500,
        );
      }
      this.collaborators.set(rec.sub, {
        sub: rec.sub,
        role: rec.role,
        username: rec.username,
        redeemed_at_ms: rec.redeemed_at_ms,
      });
    }

    let prunedOnLoad = 0;
    for (const rawInv of obj.invites) {
      if (typeof rawInv !== "object" || rawInv === null || Array.isArray(rawInv)) {
        throw new AriVerificationError(
          "invalid_config",
          "invalid invite entry in access store",
          500,
        );
      }
      const inv = rawInv as Record<string, unknown>;
      if (
        typeof inv.token !== "string" ||
        !isSafeInviteToken(inv.token) ||
        typeof inv.sandbox_id !== "string" ||
        !constantTimeStringEqual(inv.sandbox_id, this.sandboxId) ||
        typeof inv.role !== "string" ||
        !isValidRole(inv.role) ||
        !(
          inv.expires_at_ms === null ||
          (typeof inv.expires_at_ms === "number" &&
            Number.isFinite(inv.expires_at_ms))
        ) ||
        typeof inv.max_uses !== "number" ||
        !Number.isInteger(inv.max_uses) ||
        inv.max_uses < 1 ||
        typeof inv.uses !== "number" ||
        !Number.isInteger(inv.uses) ||
        inv.uses < 0
      ) {
        throw new AriVerificationError(
          "invalid_config",
          "invalid invite fields in access store",
          500,
        );
      }
      if (inv.expires_at_ms !== null && nowMs >= inv.expires_at_ms) {
        prunedOnLoad++;
        continue;
      }
      this.invites.push({
        token: inv.token,
        sandbox_id: inv.sandbox_id,
        role: inv.role,
        expires_at_ms: inv.expires_at_ms,
        max_uses: inv.max_uses,
        uses: inv.uses,
      });
    }

    if (prunedOnLoad > 0) {
      this.persist();
    }
  }

  private persist(): void {
    const payload: PersistedAccessStoreV1 = {
      v: 1,
      sandbox_id: this.sandboxId,
      collaborators: Array.from(this.collaborators.values()),
      invites: this.invites,
    };
    const encoded = Buffer.from(`${JSON.stringify(payload, null, 2)}\n`, "utf8");
    writeRegularFileAtomicNoSymlink(this.filePath, encoded, 0o600);
  }
}

function buildSecurityHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'",
    ...(extra ?? {}),
  };
}

function makeDeniedResponse(
  status: number,
  code: AriErrorCode,
  error: string,
  extraHeaders?: Record<string, string>,
): AuthResponse {
  return {
    status,
    headers: buildSecurityHeaders(extraHeaders),
    body: {
      ok: false,
      makes: "none",
      code,
      error,
    },
  };
}

function extractSingleIdentityHeader(req: RequestLike): string {
  let value: string | undefined;

  if (Array.isArray(req.rawHeaders)) {
    const matches: string[] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      if (req.rawHeaders[i].toLowerCase() === ARI1_HEADER_NAME) {
        matches.push(req.rawHeaders[i + 1]);
      }
    }
    if (matches.length > 1) {
      throw new AriVerificationError(
        "malformed_token",
        "duplicate x-anvil-roam-identity header",
        403,
      );
    }
    value = matches[0];
  } else {
    let found: string | string[] | undefined;
    for (const [k, v] of Object.entries(req.headers)) {
      if (k.toLowerCase() === ARI1_HEADER_NAME) {
        if (found !== undefined) {
          throw new AriVerificationError(
            "malformed_token",
            "duplicate x-anvil-roam-identity header",
            403,
          );
        }
        found = v;
      }
    }
    if (Array.isArray(found)) {
      if (found.length > 1) {
        throw new AriVerificationError(
          "malformed_token",
          "duplicate x-anvil-roam-identity header",
          403,
        );
      }
      value = found[0];
    } else {
      value = found;
    }
  }

  if (typeof value !== "string" || value.length === 0) {
    throw new AriVerificationError(
      "missing_identity",
      "missing x-anvil-roam-identity header",
      403,
    );
  }
  return value;
}

function drainAndCapRequestBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<"ok" | "too_large" | "aborted"> {
  return new Promise((resolve, reject) => {
    const rawContentLength = req.headers?.["content-length"];
    if (rawContentLength !== undefined) {
      const clStr = Array.isArray(rawContentLength)
        ? rawContentLength[0]
        : rawContentLength;
      if (typeof clStr === "string" && /^\d+$/.test(clStr.trim())) {
        const declaredLen = Number(clStr.trim());
        if (!Number.isSafeInteger(declaredLen) || declaredLen > maxBytes) {
          req.on("error", () => {});
          req.resume();
          resolve("too_large");
          return;
        }
      }
    }

    if (req.readableEnded) {
      resolve("ok");
      return;
    }

    let received = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("close", onClose);
    };

    const onData = (chunk: Buffer | string) => {
      if (settled) {
        return;
      }
      const len =
        typeof chunk === "string"
          ? Buffer.byteLength(chunk, "utf8")
          : chunk.length;
      received += len;
      if (received > maxBytes) {
        settled = true;
        cleanup();
        req.on("error", () => {});
        req.resume();
        resolve("too_large");
      }
    };

    const onEnd = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve("ok");
    };

    const onError = (err: Error) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      reject(err);
    };

    const onClose = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      resolve(req.complete ? "ok" : "aborted");
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("close", onClose);
  });
}

export class AnvilConnectRuntime {
  readonly sandbox: SandboxConfig;
  readonly verifier: Ari1Verifier;
  readonly accessStore: AccessStore;
  readonly replayCache: ReplayCache;
  private readonly themeCssPath?: string;
  private readonly onAdmit?: AnvilConnectOptions["onAdmit"];

  constructor(options: AnvilConnectOptions = {}) {
    const nowFn = options.now ?? (() => Date.now());

    this.sandbox =
      options.sandboxConfig !== undefined
        ? parseSandboxConfig(JSON.stringify(options.sandboxConfig))
        : loadSandboxConfigFile(
            options.sandboxConfigPath ?? DEFAULT_SANDBOX_CONFIG_PATH,
          );

    const publicKey =
      options.publicKeyPem !== undefined
        ? parseEd25519PublicKeyPEM(options.publicKeyPem)
        : loadEd25519PublicKeyFile(
            options.publicKeyPath ?? DEFAULT_PUBLIC_KEY_PATH,
          );

    this.replayCache =
      options.replayCache ??
      new ReplayCache(
        options.replayCapacity ?? DEFAULT_REPLAY_CAPACITY,
        nowFn,
      );

    this.verifier = new Ari1Verifier({
      publicKey,
      sandboxId: this.sandbox.sandbox_id,
      maxTtlSeconds: options.maxTtlSeconds ?? MAX_ARI1_TTL_SECONDS,
      maxClockSkewSeconds:
        options.maxClockSkewSeconds ?? DEFAULT_MAX_CLOCK_SKEW_SECONDS,
      replayCache: this.replayCache,
      now: nowFn,
    });

    if (options.accessStore !== undefined) {
      this.accessStore = options.accessStore;
    } else if (options.accessStorePath !== undefined) {
      this.accessStore = new FileAccessStore(
        this.sandbox.sandbox_id,
        options.accessStorePath,
        nowFn,
      );
    } else {
      this.accessStore = new InMemoryAccessStore(
        this.sandbox.sandbox_id,
        nowFn,
      );
    }
    this.themeCssPath = options.themeCssPath;
    this.onAdmit = options.onAdmit;
  }

  async authenticateRequest(req: RequestLike): Promise<AuthResponse> {
    const method = (req.method ?? "GET").toUpperCase();
    if (method !== "GET" && method !== "POST") {
      return makeDeniedResponse(
        405,
        "method_not_allowed",
        "only GET and POST are allowed",
        { allow: "GET, POST" },
      );
    }

    const rawUrl = req.url ?? SIGN_IN_PREFIX;
    if (
      typeof rawUrl !== "string" ||
      !rawUrl.startsWith("/") ||
      rawUrl.includes("//") ||
      rawUrl.includes("\\") ||
      rawUrl.includes("\0") ||
      /[\x00-\x1f\x7f]/.test(rawUrl)
    ) {
      return makeDeniedResponse(403, "malformed_token", "unsafe request target");
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, this.sandbox.public_origin);
    } catch {
      return makeDeniedResponse(403, "malformed_token", "invalid request URL");
    }

    const pathname = parsedUrl.pathname;
    const isSignIn =
      pathname === SIGN_IN_PREFIX ||
      pathname === SIGN_IN_PREFIX.slice(0, -1);
    const isRedeem =
      pathname === REDEEM_PATH || pathname === `${REDEEM_PATH}/`;

    if (!isSignIn && !isRedeem) {
      return makeDeniedResponse(404, "not_found", "unknown anvil-connect route");
    }

    // Track A / admin_only strictly disables ALL invite redemption requests.
    if (isRedeem && this.sandbox.admin_only) {
      return makeDeniedResponse(
        403,
        "invites_disabled",
        "invite redemption is disabled on admin_only benches",
      );
    }

    let claims: Ari1Claims;
    try {
      const token = extractSingleIdentityHeader(req);
      claims = this.verifier.verify(token, this.sandbox.sandbox_id);
    } catch (err) {
      if (err instanceof AriVerificationError) {
        const extra =
          err.code === "replay_cache_full" ? { "retry-after": "5" } : undefined;
        const status = err.code === "replay_cache_full" ? 503 : 403;
        return makeDeniedResponse(status, err.code, err.message, extra);
      }
      return makeDeniedResponse(
        403,
        "malformed_token",
        "identity verification failed",
      );
    }

    const isOwner = constantTimeStringEqual(
      claims.sub,
      this.sandbox.owner_principal,
    );

    // Strict admin_only enforcement: ONLY sub === owner_principal && role === "admin".
    if (this.sandbox.admin_only) {
      if (!isOwner) {
        return makeDeniedResponse(
          403,
          "admin_only_forbidden",
          "non-owner access is forbidden on admin_only benches",
        );
      }
      if (claims.role !== "admin") {
        return makeDeniedResponse(
          403,
          "admin_only_role_required",
          "admin role is required on admin_only benches",
        );
      }
      return this.finalizeAdmission(
        {
          ok: true,
          makes: "session",
          provider: PROVIDER_ID,
          sandbox_id: this.sandbox.sandbox_id,
          sub: claims.sub,
          username: claims.username,
          role: "admin",
          access: "owner",
          is_owner: true,
          redeemed: false,
          jti: claims.jti,
        },
        claims,
      );
    }

    // Short-circuit owner admission BEFORE redeemInvite so an owner visiting
    // their own single-use invite link does not burn uses for the invitee.
    if (isOwner) {
      return this.finalizeAdmission(
        {
          ok: true,
          makes: "session",
          provider: PROVIDER_ID,
          sandbox_id: this.sandbox.sandbox_id,
          sub: claims.sub,
          username: claims.username,
          role: claims.role,
          access: "owner",
          is_owner: true,
          redeemed: false,
          jti: claims.jti,
        },
        claims,
      );
    }

    if (isRedeem) {
      const tokenValues = parsedUrl.searchParams.getAll("token");
      if (tokenValues.length !== 1 || !isSafeInviteToken(tokenValues[0])) {
        return makeDeniedResponse(
          403,
          "invalid_invite",
          "missing, duplicate, or invalid invite token",
        );
      }
      const inviteToken = tokenValues[0];
      const redemption = await this.accessStore.redeemInvite(
        inviteToken,
        claims,
      );
      if (!redemption.ok || !redemption.role || !isValidRole(redemption.role)) {
        return makeDeniedResponse(
          403,
          "invalid_invite",
          redemption.error ?? "invite redemption failed",
        );
      }
      return this.finalizeAdmission(
        {
          ok: true,
          makes: "session",
          provider: PROVIDER_ID,
          sandbox_id: this.sandbox.sandbox_id,
          sub: claims.sub,
          username: claims.username,
          role: redemption.role,
          access: "collaborator",
          is_owner: false,
          redeemed: true,
          jti: claims.jti,
        },
        claims,
      );
    }

    // Previously redeemed collaborator holding a live role.
    const collaboratorRole = await this.accessStore.getCollaboratorRole(
      claims.sub,
    );
    if (collaboratorRole && isValidRole(collaboratorRole)) {
      return this.finalizeAdmission(
        {
          ok: true,
          makes: "session",
          provider: PROVIDER_ID,
          sandbox_id: this.sandbox.sandbox_id,
          sub: claims.sub,
          username: claims.username,
          role: collaboratorRole,
          access: "collaborator",
          is_owner: false,
          redeemed: false,
          jti: claims.jti,
        },
        claims,
      );
    }

    return makeDeniedResponse(
      403,
      "uninvited",
      "caller is not the owner or a redeemed collaborator",
    );
  }

  private readThemeCssBytes(): Buffer | null {
    const explicitPath =
      this.themeCssPath ??
      (process.env.ANVIL_BENCH_THEME_CSS_PATH || undefined);
    if (explicitPath !== undefined) {
      const { exists } = assertNoSymlinkPath(explicitPath, true);
      if (!exists) {
        return null;
      }
      return readRegularNoSymlinkFile(explicitPath, MAX_THEME_CSS_FILE_BYTES);
    }

    for (const candidate of [DEFAULT_THEME_CSS_PATH, BUNDLED_THEME_CSS_PATH]) {
      const { exists } = assertNoSymlinkPath(candidate, true);
      if (exists) {
        return readRegularNoSymlinkFile(candidate, MAX_THEME_CSS_FILE_BYTES);
      }
    }
    return null;
  }

  private tryHandleThemeCss(req: IncomingMessage, res: ServerResponse): boolean {
    const rawUrl = req.url ?? "";
    if (
      typeof rawUrl !== "string" ||
      !rawUrl.startsWith("/") ||
      rawUrl.includes("//") ||
      rawUrl.includes("\\") ||
      rawUrl.includes("\0") ||
      rawUrl.includes("..") ||
      /[\x00-\x1f\x7f]/.test(rawUrl)
    ) {
      return false;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, this.sandbox.public_origin);
    } catch {
      return false;
    }

    if (parsedUrl.pathname !== THEME_CSS_PATH) {
      return false;
    }

    const method = (req.method ?? "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      const denied = makeDeniedResponse(
        405,
        "method_not_allowed",
        "only GET and HEAD are allowed for theme.css",
        { allow: "GET, HEAD" },
      );
      const payload = JSON.stringify(denied.body);
      res.writeHead(denied.status, {
        ...denied.headers,
        "content-length": String(Buffer.byteLength(payload, "utf8")),
      });
      res.end(payload);
      return true;
    }

    let cssBytes: Buffer | null;
    try {
      cssBytes = this.readThemeCssBytes();
    } catch (err) {
      if (err instanceof AriVerificationError) {
        const denied = makeDeniedResponse(
          err.code === "symlink_forbidden" ? 403 : 500,
          err.code,
          err.code === "symlink_forbidden"
            ? "theme.css symlink is forbidden"
            : "theme.css unavailable",
        );
        const payload = JSON.stringify(denied.body);
        res.writeHead(denied.status, {
          ...denied.headers,
          "content-length": String(Buffer.byteLength(payload, "utf8")),
        });
        res.end(payload);
        return true;
      }
      throw err;
    }

    if (cssBytes === null) {
      const denied = makeDeniedResponse(
        404,
        "not_found",
        "theme.css not found",
      );
      const payload = JSON.stringify(denied.body);
      res.writeHead(denied.status, {
        ...denied.headers,
        "content-length": String(Buffer.byteLength(payload, "utf8")),
      });
      res.end(payload);
      return true;
    }

    res.writeHead(200, {
      "content-type": "text/css; charset=utf-8",
      "cache-control": "private, max-age=300",
      "x-content-type-options": "nosniff",
      "content-length": String(cssBytes.length),
    });
    if (method === "HEAD") {
      res.end();
    } else {
      res.end(cssBytes);
    }
    return true;
  }

  handleRequest = async (
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> => {
    try {
      const method = (req.method ?? "GET").toUpperCase();
      if (method === "POST" && typeof req.on === "function") {
        const bodyStatus = await drainAndCapRequestBody(
          req,
          MAX_POST_BODY_BYTES,
        );
        if (bodyStatus === "aborted") {
          if (!res.writableEnded) {
            res.end();
          }
          return;
        }
        if (bodyStatus === "too_large") {
          const denied = makeDeniedResponse(
            413,
            "payload_too_large",
            `request body exceeds ${MAX_POST_BODY_BYTES} byte limit`,
            { connection: "close" },
          );
          const payload = JSON.stringify(denied.body);
          res.writeHead(denied.status, {
            ...denied.headers,
            "content-length": String(Buffer.byteLength(payload, "utf8")),
          });
          res.end(payload);
          return;
        }
      }

      if (this.tryHandleThemeCss(req, res)) {
        return;
      }

      const result = await this.authenticateRequest(req);
      const payload = JSON.stringify(result.body);
      res.writeHead(result.status, {
        ...result.headers,
        "content-length": String(Buffer.byteLength(payload, "utf8")),
      });
      res.end(payload);
    } catch {
      if (!res.headersSent) {
        const body = JSON.stringify({
          ok: false,
          makes: "none",
          code: "invalid_config",
          error: "internal verifier error",
        });
        res.writeHead(500, {
          ...buildSecurityHeaders(),
          "content-length": String(Buffer.byteLength(body, "utf8")),
        });
        res.end(body);
      } else {
        res.end();
      }
    }
  };

  private async finalizeAdmission(
    admission: SessionAdmission,
    claims: Ari1Claims,
  ): Promise<AuthResponse> {
    if (this.onAdmit) {
      const sessionMeta = await this.onAdmit(admission, claims);
      if (sessionMeta && typeof sessionMeta === "object") {
        admission.session = sessionMeta;
      }
    }
    return {
      status: 200,
      headers: buildSecurityHeaders(),
      body: admission,
    };
  }
}

export function createAnvilConnectHandler(
  options: AnvilConnectOptions = {},
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const runtime = new AnvilConnectRuntime(options);
  return runtime.handleRequest;
}

export function createAnvilConnectServer(
  options: AnvilConnectOptions = {},
): { server: Server; runtime: AnvilConnectRuntime } {
  const runtime = new AnvilConnectRuntime(options);
  const server = http.createServer((req, res) => {
    void runtime.handleRequest(req, res);
  });
  return { server, runtime };
}
