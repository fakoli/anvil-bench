import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import {
  ARI1_HEADER_NAME,
  ARI1_PREFIX,
  Ari1Verifier,
  AriVerificationError,
  AnvilConnectRuntime,
  DEFAULT_ACCESS_STORE_PATH,
  FileAccessStore,
  InMemoryAccessStore,
  MAX_ARI1_TOKEN_BYTES,
  MAX_POST_BODY_BYTES,
  REDEEM_PATH,
  ReplayCache,
  SIGN_IN_PREFIX,
  THEME_CSS_PATH,
  constantTimeStringEqual,
  createAnvilConnectHandler,
  createAnvilConnectServer,
  decodeStrictBase64URL,
  loadEd25519PublicKeyFile,
  loadSandboxConfigFile,
  parseEd25519PublicKeyPEM,
  parseSandboxConfig,
  parseStrictFlatJsonObject,
} from "./server.ts";
import {
  PLUGIN_ID,
  PROVIDER_ID,
  createAnvilConnectPlugin,
  register,
} from "./plugin.ts";

const OWNER_SUB = `human:${"a".repeat(64)}`;
const COLLAB_SUB = `human:${"b".repeat(64)}`;
const UNINVITED_SUB = `human:${"c".repeat(64)}`;
const ADMIN_SUB = `human:${"d".repeat(64)}`;
const PUBLIC_ORIGIN = "https://bench.example.test";
const BASE_NOW_SEC = 1766680000;

function makeEd25519Pair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  return { publicKey, privateKey, publicPem };
}

function randomJti() {
  return crypto.randomBytes(16).toString("hex");
}

function signRawAri1(privateKey, rawPayloadBytes, prefix = ARI1_PREFIX) {
  const payloadB64 = Buffer.from(rawPayloadBytes).toString("base64url");
  const signingInput = `${prefix}.${payloadB64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKey);
  return `${signingInput}.${sig.toString("base64url")}`;
}

function signAri1Claims(privateKey, overrides = {}, nowSec = BASE_NOW_SEC) {
  const claims = {
    v: 1,
    sandbox_id: "alice",
    sub: OWNER_SUB,
    username: "alice",
    role: "member",
    iat: nowSec,
    exp: nowSec + 30,
    jti: randomJti(),
    ...overrides,
  };
  return signRawAri1(privateKey, Buffer.from(JSON.stringify(claims), "utf8"));
}

function makeTempDir() {
  const realTmp = fs.realpathSync(os.tmpdir());
  return fs.mkdtempSync(path.join(realTmp, "anvil-connect-plugin-test-"));
}

function writeFixtureFiles(dir, publicPem, sandboxObj) {
  const pubPath = path.join(dir, "roam-proxy.pub");
  const sandboxPath = path.join(dir, "sandbox.json");
  fs.writeFileSync(pubPath, publicPem, { mode: 0o444 });
  fs.writeFileSync(sandboxPath, JSON.stringify(sandboxObj, null, 2), {
    mode: 0o444,
  });
  return { pubPath, sandboxPath };
}

async function httpRequestRaw(
  server,
  reqPath,
  { method = "GET", headers = {}, body = null, agent = undefined } = {},
) {
  await new Promise((resolve) => {
    if (server.listening) {
      resolve();
    } else {
      server.listen(0, "127.0.0.1", resolve);
    }
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: addr.port,
        path: reqPath,
        method,
        headers,
        agent,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          resolve({
            status: res.statusCode,
            headers: res.headers,
            raw,
          });
        });
      },
    );
    req.on("error", reject);
    if (body !== null && body !== undefined) {
      if (Array.isArray(body)) {
        for (const chunk of body) {
          req.write(chunk);
        }
        req.end();
      } else {
        req.end(body);
      }
    } else {
      req.end();
    }
  });
}

async function httpRequest(server, reqPath, options = {}) {
  const res = await httpRequestRaw(server, reqPath, options);
  return {
    status: res.status,
    headers: res.headers,
    body: JSON.parse(res.raw),
  };
}

describe("anvil.connect Ed25519 key & sandbox.json loading", () => {
  it("loads valid Ed25519 SPKI public key and sandbox.json from regular files", () => {
    const dir = makeTempDir();
    try {
      const { publicPem } = makeEd25519Pair();
      const { pubPath, sandboxPath } = writeFixtureFiles(dir, publicPem, {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
      });

      const pubKey = loadEd25519PublicKeyFile(pubPath);
      assert.equal(pubKey.asymmetricKeyType, "ed25519");

      const cfg = loadSandboxConfigFile(sandboxPath);
      assert.deepEqual(cfg, {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
        admin_only: false,
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects symlinked public key, symlinked sandbox.json, and symlinked parent directory", () => {
    const dir = makeTempDir();
    try {
      const { publicPem } = makeEd25519Pair();
      const { pubPath, sandboxPath } = writeFixtureFiles(dir, publicPem, {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
      });

      const pubLink = path.join(dir, "roam-proxy-link.pub");
      const sandboxLink = path.join(dir, "sandbox-link.json");
      const dirLink = path.join(dir, "etc-link");
      fs.symlinkSync(pubPath, pubLink);
      fs.symlinkSync(sandboxPath, sandboxLink);
      fs.symlinkSync(dir, dirLink);

      assert.throws(
        () => loadEd25519PublicKeyFile(pubLink),
        (err) => err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.throws(
        () => loadSandboxConfigFile(sandboxLink),
        (err) => err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.throws(
        () => loadEd25519PublicKeyFile(path.join(dirLink, "roam-proxy.pub")),
        (err) => err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects non-Ed25519 public keys (RSA, ECDSA P-256, X25519, private key, multi-block, all-zero)", () => {
    const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPem = rsa.publicKey.export({ type: "spki", format: "pem" }).toString();
    assert.throws(
      () => parseEd25519PublicKeyPEM(rsaPem),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );

    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const ecPem = ec.publicKey.export({ type: "spki", format: "pem" }).toString();
    assert.throws(
      () => parseEd25519PublicKeyPEM(ecPem),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );

    const x25519 = crypto.generateKeyPairSync("x25519");
    const x25519Pem = x25519.publicKey.export({ type: "spki", format: "pem" }).toString();
    assert.throws(
      () => parseEd25519PublicKeyPEM(x25519Pem),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );

    const ed = makeEd25519Pair();
    const privPem = ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    assert.throws(
      () => parseEd25519PublicKeyPEM(privPem),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );

    // Multiple PEM blocks rejected.
    assert.throws(
      () => parseEd25519PublicKeyPEM(`${ed.publicPem}\n${ed.publicPem}`),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );

    // Invalid UTF-8 bytes rejected with invalid_key.
    assert.throws(
      () => parseEd25519PublicKeyPEM(Buffer.from([0xff, 0xfe, 0x00])),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );

    // All-zero Ed25519 SPKI key rejected.
    const zeroSpkiDer = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      Buffer.alloc(32, 0),
    ]);
    const zeroPem = `-----BEGIN PUBLIC KEY-----\n${zeroSpkiDer.toString("base64")}\n-----END PUBLIC KEY-----\n`;
    assert.throws(
      () => parseEd25519PublicKeyPEM(zeroPem),
      (err) => err instanceof AriVerificationError && err.code === "invalid_key",
    );
  });

  it("rejects malformed, duplicate-key, unknown-field, and localhost sandbox.json configs", () => {
    assert.throws(
      () =>
        parseSandboxConfig(
          JSON.stringify({
            sandbox_id: "alice",
            owner_principal: OWNER_SUB,
            owner_username: "alice",
            public_origin: PUBLIC_ORIGIN,
            extra_field: true,
          }),
        ),
      (err) => err instanceof AriVerificationError && err.code === "unknown_claim",
    );

    assert.throws(
      () =>
        parseSandboxConfig(
          `{"sandbox_id":"alice","sandbox_id":"bob","owner_principal":"${OWNER_SUB}","owner_username":"alice","public_origin":"${PUBLIC_ORIGIN}"}`,
        ),
      (err) => err instanceof AriVerificationError && err.code === "duplicate_claim",
    );

    for (const badOrigin of [
      "https://localhost",
      "https://sub.localhost",
      "https://a.b.localhost",
      "https://localhost.",
      "https://bench.localhost.",
    ]) {
      assert.throws(
        () =>
          parseSandboxConfig(
            JSON.stringify({
              sandbox_id: "alice",
              owner_principal: OWNER_SUB,
              owner_username: "alice",
              public_origin: badOrigin,
            }),
          ),
        (err) => err instanceof AriVerificationError && err.code === "invalid_config",
      );
    }

    assert.throws(
      () =>
        parseSandboxConfig(
          JSON.stringify({
            sandbox_id: "alice",
            owner_principal: OWNER_SUB,
            owner_username: "alice",
            public_origin: PUBLIC_ORIGIN,
            admin_only: "true",
          }),
        ),
      (err) => err instanceof AriVerificationError && err.code === "invalid_config",
    );
  });
});

describe("ari1 cryptographic, base64url, UTF-8, JSON, and temporal verification", () => {
  it("verifies a valid ari1 assertion and enforces constant-time helpers", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    let nowMs = BASE_NOW_SEC * 1000;
    const verifier = new Ari1Verifier({
      publicKey,
      sandboxId: "alice",
      now: () => nowMs,
    });

    const token = signAri1Claims(privateKey, {}, BASE_NOW_SEC);
    const claims = verifier.verify(token);
    assert.equal(claims.v, 1);
    assert.equal(claims.sandbox_id, "alice");
    assert.equal(claims.sub, OWNER_SUB);
    assert.equal(claims.username, "alice");
    assert.equal(claims.role, "member");
    assert.equal(constantTimeStringEqual("alice", "alice"), true);
    assert.equal(constantTimeStringEqual("alice", "bob"), false);
    assert.equal(constantTimeStringEqual("alice", "alice2"), false);
  });

  it("rejects strict unpadded base64url violations (padding, +, /, whitespace, non-canonical bits)", () => {
    assert.throws(
      () => decodeStrictBase64URL("YWJj="),
      (err) => err instanceof AriVerificationError && err.code === "malformed_token",
    );
    assert.throws(
      () => decodeStrictBase64URL("ab+c"),
      (err) => err instanceof AriVerificationError && err.code === "malformed_token",
    );
    assert.throws(
      () => decodeStrictBase64URL("ab/c"),
      (err) => err instanceof AriVerificationError && err.code === "malformed_token",
    );
    assert.throws(
      () => decodeStrictBase64URL("YWJj\n"),
      (err) => err instanceof AriVerificationError && err.code === "malformed_token",
    );
    // "AB" decodes to [0x00] whose canonical unpadded base64url is "AA", not "AB".
    assert.throws(
      () => decodeStrictBase64URL("AB"),
      (err) => err instanceof AriVerificationError && err.code === "malformed_token",
    );
  });

  it("rejects forged signature, wrong key, tampered payload, oversized token", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    const attacker = makeEd25519Pair();
    const replayCache = new ReplayCache(100, () => BASE_NOW_SEC * 1000);
    const verifier = new Ari1Verifier({
      publicKey,
      sandboxId: "alice",
      replayCache,
      now: () => BASE_NOW_SEC * 1000,
    });

    const jti = randomJti();
    const valid = signAri1Claims(privateKey, { jti });
    const parts = valid.split(".");
    const tamperedSig = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -1)}${parts[2].endsWith("A") ? "B" : "A"}`;
    assert.throws(
      () => verifier.verify(tamperedSig),
      (err) => err instanceof AriVerificationError && err.code === "invalid_signature",
    );

    const forged = signAri1Claims(attacker.privateKey, { jti });
    assert.throws(
      () => verifier.verify(forged),
      (err) => err instanceof AriVerificationError && err.code === "invalid_signature",
    );

    const oversized = `ari1.${"A".repeat(MAX_ARI1_TOKEN_BYTES)}.${parts[2]}`;
    assert.throws(
      () => verifier.verify(oversized),
      (err) => err instanceof AriVerificationError && err.code === "token_too_large",
    );

    // Failed checks must NOT poison the replay cache.
    assert.equal(replayCache.contains(jti), false);
    assert.equal(replayCache.size(), 0);
  });

  it("rejects invalid UTF-8 payload BEFORE JSON.parse", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    const verifier = new Ari1Verifier({
      publicKey,
      sandboxId: "alice",
      now: () => BASE_NOW_SEC * 1000,
    });

    const invalidUtf8Json = Buffer.concat([
      Buffer.from(`{"v":1,"sandbox_id":"alice","sub":"human:`),
      Buffer.from([0xff, 0xfe]),
      Buffer.from(
        `","username":"alice","role":"member","iat":${BASE_NOW_SEC},"exp":${BASE_NOW_SEC + 30},"jti":"${randomJti()}"}`,
      ),
    ]);
    const token = signRawAri1(privateKey, invalidUtf8Json);

    // Invalid UTF-8 bytes rejected BEFORE JSON.parse
    assert.throws(
      () => verifier.verify(token),
      (err) =>
        err instanceof AriVerificationError &&
        err.code === "malformed_token" &&
        /UTF-8/.test(err.message),
    );

    // UTF-8 BOM-prefixed JSON payload rejected fail-closed (F003 regression)
    const bomPrefixedJson = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from(
        JSON.stringify({
          v: 1,
          sandbox_id: "alice",
          sub: OWNER_SUB,
          username: "alice",
          role: "member",
          iat: BASE_NOW_SEC,
          exp: BASE_NOW_SEC + 30,
          jti: randomJti(),
        }),
        "utf8",
      ),
    ]);
    const bomToken = signRawAri1(privateKey, bomPrefixedJson);
    assert.throws(
      () => verifier.verify(bomToken),
      (err) =>
        err instanceof AriVerificationError &&
        err.code === "malformed_token" &&
        /BOM/.test(err.message),
    );

    // BOM-prefixed sandbox.json also rejected fail-closed
    const bomSandbox = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from(
        JSON.stringify({
          sandbox_id: "alice",
          owner_principal: OWNER_SUB,
          owner_username: "alice",
          public_origin: PUBLIC_ORIGIN,
        }),
        "utf8",
      ),
    ]);
    assert.throws(
      () => parseSandboxConfig(bomSandbox),
      (err) =>
        err instanceof AriVerificationError &&
        err.code === "malformed_token" &&
        /BOM/.test(err.message),
    );
  });

  it("rejects duplicate JSON keys (literal and unicode-escaped), unknown fields, missing fields, floats, and trailing data", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    const verifier = new Ari1Verifier({
      publicKey,
      sandboxId: "alice",
      now: () => BASE_NOW_SEC * 1000,
    });

    const baseFields = `"v":1,"sandbox_id":"alice","sub":"${OWNER_SUB}","username":"alice","role":"member","iat":${BASE_NOW_SEC},"exp":${BASE_NOW_SEC + 30},"jti":"${randomJti()}"`;

    // Literal duplicate key
    const dupLiteral = signRawAri1(
      privateKey,
      Buffer.from(`{${baseFields},"role":"admin"}`, "utf8"),
    );
    assert.throws(
      () => verifier.verify(dupLiteral),
      (err) => err instanceof AriVerificationError && err.code === "duplicate_claim",
    );

    // Unicode-escaped duplicate key ("s\u0075b" === "sub")
    const dupEscaped = signRawAri1(
      privateKey,
      Buffer.from(`{${baseFields},"s\\u0075b":"${COLLAB_SUB}"}`, "utf8"),
    );
    assert.throws(
      () => verifier.verify(dupEscaped),
      (err) => err instanceof AriVerificationError && err.code === "duplicate_claim",
    );

    // Unknown field
    const unknownField = signRawAri1(
      privateKey,
      Buffer.from(`{${baseFields},"admin":true}`, "utf8"),
    );
    assert.throws(
      () => verifier.verify(unknownField),
      (err) => err instanceof AriVerificationError && err.code === "unknown_claim",
    );

    // Missing required claim (jti)
    const missingClaim = signRawAri1(
      privateKey,
      Buffer.from(
        `{"v":1,"sandbox_id":"alice","sub":"${OWNER_SUB}","username":"alice","role":"member","iat":${BASE_NOW_SEC},"exp":${BASE_NOW_SEC + 30}}`,
        "utf8",
      ),
    );
    assert.throws(
      () => verifier.verify(missingClaim),
      (err) => err instanceof AriVerificationError && err.code === "missing_claim",
    );

    // Float integer claim (v: 1.0)
    const floatVersion = signRawAri1(
      privateKey,
      Buffer.from(
        `{"v":1.0,"sandbox_id":"alice","sub":"${OWNER_SUB}","username":"alice","role":"member","iat":${BASE_NOW_SEC},"exp":${BASE_NOW_SEC + 30},"jti":"${randomJti()}"}`,
        "utf8",
      ),
    );
    assert.throws(
      () => verifier.verify(floatVersion),
      (err) => err instanceof AriVerificationError && err.code === "invalid_claim",
    );

    // Trailing data after JSON object
    const trailing = signRawAri1(
      privateKey,
      Buffer.from(`{${baseFields}}{}`, "utf8"),
    );
    assert.throws(
      () => verifier.verify(trailing),
      (err) => err instanceof AriVerificationError && err.code === "malformed_token",
    );

    // Direct parser test for null and nested object
    assert.throws(
      () => parseStrictFlatJsonObject(Buffer.from('{"a":null}', "utf8"), ["a"], ["a"]),
      (err) => err instanceof AriVerificationError && err.code === "invalid_claim",
    );
    assert.throws(
      () => parseStrictFlatJsonObject(Buffer.from('{"a":{}}', "utf8"), ["a"], ["a"]),
      (err) => err instanceof AriVerificationError && err.code === "invalid_claim",
    );
  });

  it("enforces <= 30s TTL, +-5s clock skew, expiry, wrong sandbox_id, replay, and 503 cache saturation", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    let nowMs = BASE_NOW_SEC * 1000;
    const replayCache = new ReplayCache(2, () => nowMs);
    const verifier = new Ari1Verifier({
      publicKey,
      sandboxId: "alice",
      replayCache,
      now: () => nowMs,
    });

    // TTL > 30s rejected
    const longTtl = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC,
      exp: BASE_NOW_SEC + 31,
    });
    assert.throws(
      () => verifier.verify(longTtl),
      (err) => err instanceof AriVerificationError && err.code === "invalid_claim",
    );

    // Future-skewed > 5s rejected (iat = now + 6s)
    const futureSkewed = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC + 6,
      exp: BASE_NOW_SEC + 36,
    });
    assert.throws(
      () => verifier.verify(futureSkewed),
      (err) => err instanceof AriVerificationError && err.code === "token_not_yet_valid",
    );

    // Exact +5s clock skew boundary accepted
    const atFutureBoundary = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC + 5,
      exp: BASE_NOW_SEC + 25,
    });
    assert.equal(verifier.verify(atFutureBoundary).sandbox_id, "alice");

    // Expired beyond 5s skew rejected (exp + 5s === now)
    const expiredToken = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC - 35,
      exp: BASE_NOW_SEC - 5,
    });
    assert.throws(
      () => verifier.verify(expiredToken),
      (err) => err instanceof AriVerificationError && err.code === "token_expired",
    );

    // Wrong sandbox_id rejected without consuming replay slot
    const wrongSandboxJti = randomJti();
    const wrongSandbox = signAri1Claims(privateKey, {
      sandbox_id: "bob",
      jti: wrongSandboxJti,
    });
    assert.throws(
      () => verifier.verify(wrongSandbox),
      (err) => err instanceof AriVerificationError && err.code === "claim_mismatch",
    );
    assert.equal(replayCache.contains(wrongSandboxJti), false);

    // Fill second slot (capacity = 2)
    const secondJti = randomJti();
    const secondToken = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC,
      exp: BASE_NOW_SEC + 10,
      jti: secondJti,
    });
    assert.equal(verifier.verify(secondToken).jti, secondJti);

    // Replaying secondToken fails with replay_detected (403)
    assert.throws(
      () => verifier.verify(secondToken),
      (err) =>
        err instanceof AriVerificationError &&
        err.code === "replay_detected" &&
        err.httpStatus === 403,
    );

    // Third fresh valid token hits cache saturation -> 503 replay_cache_full
    const thirdToken = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC,
      exp: BASE_NOW_SEC + 30,
    });
    assert.throws(
      () => verifier.verify(thirdToken),
      (err) =>
        err instanceof AriVerificationError &&
        err.code === "replay_cache_full" &&
        err.httpStatus === 503,
    );

    // Live entries were NOT evicted: secondToken is still rejected as replay
    assert.equal(replayCache.contains(secondJti), true);
    assert.throws(
      () => verifier.verify(secondToken),
      (err) => err instanceof AriVerificationError && err.code === "replay_detected",
    );

    // Advance clock past secondToken's retainUntil (exp + 5s = +15s): pruning frees space
    nowMs = (BASE_NOW_SEC + 16) * 1000;
    const fourthToken = signAri1Claims(privateKey, {
      iat: BASE_NOW_SEC + 16,
      exp: BASE_NOW_SEC + 46,
    });
    assert.equal(verifier.verify(fourthToken).sandbox_id, "alice");
  });
});

describe("anvil.connect HTTP admission, invites, and admin_only Track A enforcement", () => {
  it("admits owner, redeems collaborator invite, admits subsequent collaborator sign-in, and rejects uninvited callers with 403 makes:none", async () => {
    const dir = makeTempDir();
    const { privateKey, publicPem } = makeEd25519Pair();
    let nowMs = BASE_NOW_SEC * 1000;
    const { pubPath, sandboxPath } = writeFixtureFiles(dir, publicPem, {
      sandbox_id: "alice",
      owner_principal: OWNER_SUB,
      owner_username: "alice",
      public_origin: PUBLIC_ORIGIN,
    });
    const store = new InMemoryAccessStore("alice", () => nowMs);
    const invite = store.createInvite({
      role: "member",
      expiresAtMs: nowMs + 60_000,
    });

    const { server } = createAnvilConnectServer({
      publicKeyPath: pubPath,
      sandboxConfigPath: sandboxPath,
      accessStore: store,
      now: () => nowMs,
    });

    try {
      // 1. Valid owner auto sign-in
      const ownerToken = signAri1Claims(privateKey, {
        sub: OWNER_SUB,
        username: "alice",
        role: "member",
      });
      const ownerRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: ownerToken },
      });
      assert.equal(ownerRes.status, 200);
      assert.equal(ownerRes.headers["cache-control"], "no-store");
      assert.equal(ownerRes.headers["set-cookie"], undefined);
      assert.equal(ownerRes.body.ok, true);
      assert.equal(ownerRes.body.makes, "session");
      assert.equal(ownerRes.body.access, "owner");
      assert.equal(ownerRes.body.is_owner, true);
      assert.equal(ownerRes.body.role, "member");
      assert.equal(ownerRes.body.sub, OWNER_SUB);

      // 2. Uninvited caller -> HTTP 403 with makes: "none"
      const uninvitedToken = signAri1Claims(privateKey, {
        sub: UNINVITED_SUB,
        username: "eve",
        role: "member",
      });
      const uninvitedRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: uninvitedToken },
      });
      assert.equal(uninvitedRes.status, 403);
      assert.equal(uninvitedRes.body.ok, false);
      assert.equal(uninvitedRes.body.makes, "none");
      assert.equal(uninvitedRes.body.code, "uninvited");

      // 3. Duplicate token query parameter rejected (HTTP parameter pollution guard)
      const dupParamToken = signAri1Claims(privateKey, {
        sub: COLLAB_SUB,
        username: "bob",
        role: "member",
      });
      const dupParamRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}&token=${encodeURIComponent(invite.token)}`,
        {
          headers: { [ARI1_HEADER_NAME]: dupParamToken },
        },
      );
      assert.equal(dupParamRes.status, 403);
      assert.equal(dupParamRes.body.ok, false);
      assert.equal(dupParamRes.body.makes, "none");
      assert.equal(dupParamRes.body.code, "invalid_invite");

      // 4. Collaborator redeems valid single-use invite token
      const redeemToken = signAri1Claims(privateKey, {
        sub: COLLAB_SUB,
        username: "bob",
        role: "member",
      });
      const redeemRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: { [ARI1_HEADER_NAME]: redeemToken },
        },
      );
      assert.equal(redeemRes.status, 200);
      assert.equal(redeemRes.body.ok, true);
      assert.equal(redeemRes.body.makes, "session");
      assert.equal(redeemRes.body.access, "collaborator");
      assert.equal(redeemRes.body.is_owner, false);
      assert.equal(redeemRes.body.redeemed, true);
      assert.equal(redeemRes.body.role, "member");

      // 4. Reusing single-use invite token fails with 403 makes: "none"
      const reuseInviteToken = signAri1Claims(privateKey, {
        sub: UNINVITED_SUB,
        username: "eve",
        role: "member",
      });
      const reuseRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: { [ARI1_HEADER_NAME]: reuseInviteToken },
        },
      );
      assert.equal(reuseRes.status, 403);
      assert.equal(reuseRes.body.ok, false);
      assert.equal(reuseRes.body.makes, "none");
      assert.equal(reuseRes.body.code, "invalid_invite");

      // 5. Previously redeemed collaborator signs in without invite token
      const collabSignInToken = signAri1Claims(privateKey, {
        sub: COLLAB_SUB,
        username: "bob",
        role: "member",
      });
      const collabRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: collabSignInToken },
      });
      assert.equal(collabRes.status, 200);
      assert.equal(collabRes.body.ok, true);
      assert.equal(collabRes.body.makes, "session");
      assert.equal(collabRes.body.access, "collaborator");
      assert.equal(collabRes.body.role, "member");

      // 6. Revoked collaborator is denied with 403 makes: "none"
      store.revokeCollaborator(COLLAB_SUB);
      const revokedCollabToken = signAri1Claims(privateKey, {
        sub: COLLAB_SUB,
        username: "bob",
        role: "member",
      });
      const revokedRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: revokedCollabToken },
      });
      assert.equal(revokedRes.status, 403);
      assert.equal(revokedRes.body.ok, false);
      assert.equal(revokedRes.body.makes, "none");
      assert.equal(revokedRes.body.code, "uninvited");
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("returns HTTP 503 with Retry-After and makes:none on replay cache saturation", async () => {
    const { privateKey, publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const { server } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
        admin_only: false,
      },
      replayCapacity: 1,
      now: () => nowMs,
    });

    try {
      const first = signAri1Claims(privateKey, { sub: OWNER_SUB });
      const firstRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: first },
      });
      assert.equal(firstRes.status, 200);

      // Replaying first token -> 403
      const replayRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: first },
      });
      assert.equal(replayRes.status, 403);
      assert.equal(replayRes.body.ok, false);
      assert.equal(replayRes.body.makes, "none");
      assert.equal(replayRes.body.code, "replay_detected");

      // Fresh token while cache is saturated -> 503
      const second = signAri1Claims(privateKey, { sub: OWNER_SUB });
      const satRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: second },
      });
      assert.equal(satRes.status, 503);
      assert.equal(satRes.headers["retry-after"], "5");
      assert.equal(satRes.body.ok, false);
      assert.equal(satRes.body.makes, "none");
      assert.equal(satRes.body.code, "replay_cache_full");
    } finally {
      server.close();
    }
  });

  it("enforces admin_only: true strictly (only owner+admin allowed; denies non-owner, member role, and ALL invite-redeem with 403 makes:none)", async () => {
    const { privateKey, publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const store = new InMemoryAccessStore("operator", () => nowMs);
    // Even if a collaborator or invite exists in the store, admin_only MUST deny them.
    store.addCollaborator(COLLAB_SUB, "admin", "bob");
    const invite = store.createInvite({ role: "admin" });

    const { server } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: {
        sandbox_id: "operator",
        owner_principal: ADMIN_SUB,
        owner_username: "operator",
        public_origin: PUBLIC_ORIGIN,
        admin_only: true,
      },
      accessStore: store,
      now: () => nowMs,
    });

    try {
      // 1. Owner with role "admin" succeeds
      const okToken = signAri1Claims(privateKey, {
        sandbox_id: "operator",
        sub: ADMIN_SUB,
        username: "operator",
        role: "admin",
      });
      const okRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: okToken },
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.body.ok, true);
      assert.equal(okRes.body.makes, "session");
      assert.equal(okRes.body.role, "admin");
      assert.equal(okRes.body.is_owner, true);

      // 2. Owner with role "member" -> 403 makes: "none"
      const memberOwnerToken = signAri1Claims(privateKey, {
        sandbox_id: "operator",
        sub: ADMIN_SUB,
        username: "operator",
        role: "member",
      });
      const memberOwnerRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: memberOwnerToken },
      });
      assert.equal(memberOwnerRes.status, 403);
      assert.equal(memberOwnerRes.body.ok, false);
      assert.equal(memberOwnerRes.body.makes, "none");
      assert.equal(memberOwnerRes.body.code, "admin_only_role_required");

      // 3. Non-owner (even with role "admin" and store entry) -> 403 makes: "none"
      const nonOwnerAdminToken = signAri1Claims(privateKey, {
        sandbox_id: "operator",
        sub: COLLAB_SUB,
        username: "bob",
        role: "admin",
      });
      const nonOwnerRes = await httpRequest(server, SIGN_IN_PREFIX, {
        headers: { [ARI1_HEADER_NAME]: nonOwnerAdminToken },
      });
      assert.equal(nonOwnerRes.status, 403);
      assert.equal(nonOwnerRes.body.ok, false);
      assert.equal(nonOwnerRes.body.makes, "none");
      assert.equal(nonOwnerRes.body.code, "admin_only_forbidden");

      // 4. Invite-redeem request from collaborator -> 403 makes: "none"
      const collabRedeemToken = signAri1Claims(privateKey, {
        sandbox_id: "operator",
        sub: COLLAB_SUB,
        username: "bob",
        role: "admin",
      });
      const collabRedeemRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: { [ARI1_HEADER_NAME]: collabRedeemToken },
        },
      );
      assert.equal(collabRedeemRes.status, 403);
      assert.equal(collabRedeemRes.body.ok, false);
      assert.equal(collabRedeemRes.body.makes, "none");
      assert.equal(collabRedeemRes.body.code, "invites_disabled");

      // 5. Invite-redeem request even from owner+admin -> 403 makes: "none"
      const ownerRedeemToken = signAri1Claims(privateKey, {
        sandbox_id: "operator",
        sub: ADMIN_SUB,
        username: "operator",
        role: "admin",
      });
      const ownerRedeemRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: { [ARI1_HEADER_NAME]: ownerRedeemToken },
        },
      );
      assert.equal(ownerRedeemRes.status, 403);
      assert.equal(ownerRedeemRes.body.ok, false);
      assert.equal(ownerRedeemRes.body.makes, "none");
      assert.equal(ownerRedeemRes.body.code, "invites_disabled");
    } finally {
      server.close();
    }
  });

  it("rejects missing, duplicate, forged, wrong-sandbox, expired, and future-skewed assertions over HTTP with 403 makes:none", async () => {
    const { privateKey, publicPem } = makeEd25519Pair();
    const attacker = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const runtime = new AnvilConnectRuntime({
      publicKeyPem: publicPem,
      sandboxConfig: {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
        admin_only: false,
      },
      now: () => nowMs,
    });

    // Missing header
    const missing = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: {},
    });
    assert.equal(missing.status, 403);
    assert.equal(missing.body.makes, "none");
    assert.equal(missing.body.code, "missing_identity");

    // Empty header in both normalized headers and rawHeaders classified consistently as missing_identity (F006)
    const emptyRaw = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: { [ARI1_HEADER_NAME]: "" },
      rawHeaders: [ARI1_HEADER_NAME, ""],
    });
    assert.equal(emptyRaw.status, 403);
    assert.equal(emptyRaw.body.makes, "none");
    assert.equal(emptyRaw.body.code, "missing_identity");

    const emptyNormalized = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: { [ARI1_HEADER_NAME]: "" },
    });
    assert.equal(emptyNormalized.status, 403);
    assert.equal(emptyNormalized.body.makes, "none");
    assert.equal(emptyNormalized.body.code, "missing_identity");

    // Duplicate header via rawHeaders
    const valid = signAri1Claims(privateKey, {});
    const dup = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: { [ARI1_HEADER_NAME]: valid },
      rawHeaders: [ARI1_HEADER_NAME, valid, ARI1_HEADER_NAME, valid],
    });
    assert.equal(dup.status, 403);
    assert.equal(dup.body.makes, "none");
    assert.equal(dup.body.code, "malformed_token");

    // Forged signature
    const forged = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: { [ARI1_HEADER_NAME]: signAri1Claims(attacker.privateKey, {}) },
    });
    assert.equal(forged.status, 403);
    assert.equal(forged.body.makes, "none");
    assert.equal(forged.body.code, "invalid_signature");

    // Wrong sandbox_id
    const wrongSandbox = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: { [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sandbox_id: "bob" }) },
    });
    assert.equal(wrongSandbox.status, 403);
    assert.equal(wrongSandbox.body.makes, "none");
    assert.equal(wrongSandbox.body.code, "claim_mismatch");

    // Expired
    const expired = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: {
        [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
          iat: BASE_NOW_SEC - 40,
          exp: BASE_NOW_SEC - 10,
        }),
      },
    });
    assert.equal(expired.status, 403);
    assert.equal(expired.body.makes, "none");
    assert.equal(expired.body.code, "token_expired");

    // Future-skewed > 5s
    const future = await runtime.authenticateRequest({
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: {
        [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
          iat: BASE_NOW_SEC + 6,
          exp: BASE_NOW_SEC + 30,
        }),
      },
    });
    assert.equal(future.status, 403);
    assert.equal(future.body.makes, "none");
    assert.equal(future.body.code, "token_not_yet_valid");
  });

  it("rejects non-finite invite expiresAtMs timestamps fail-closed (F002 regression)", () => {
    const store = new InMemoryAccessStore("alice", () => BASE_NOW_SEC * 1000);
    for (const badTs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, null]) {
      assert.throws(
        () => store.createInvite({ expiresAtMs: badTs }),
        (err) => err instanceof AriVerificationError && err.code === "invalid_config",
      );
    }
    const neverExpires = store.createInvite();
    assert.equal(neverExpires.expires_at_ms, null);
  });

  it("catches async rejections from accessStore and onAdmit directly inside handleRequest with sanitized 500 makes:none (F001 regression)", async () => {
    const { privateKey, publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const baseSandbox = {
      sandbox_id: "alice",
      owner_principal: OWNER_SUB,
      owner_username: "alice",
      public_origin: PUBLIC_ORIGIN,
      admin_only: false,
    };

    const runDirectHandler = async (handler, req) => {
      let status = 0;
      let headers = {};
      let bodyText = "";
      const res = {
        headersSent: false,
        writeHead(s, h) {
          status = s;
          headers = h;
          this.headersSent = true;
        },
        end(chunk = "") {
          bodyText += String(chunk);
        },
      };
      await handler(req, res);
      return { status, headers, body: JSON.parse(bodyText) };
    };

    // 1. Failing getCollaboratorRole
    const failingLookupHandler = createAnvilConnectHandler({
      publicKeyPem: publicPem,
      sandboxConfig: baseSandbox,
      now: () => nowMs,
      accessStore: {
        async getCollaboratorRole() {
          throw new Error("secret db password leaked");
        },
        async redeemInvite() {
          return { ok: false, error: "unused" };
        },
      },
    });
    const lookupRes = await runDirectHandler(failingLookupHandler, {
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: {
        [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: COLLAB_SUB, username: "bob" }),
      },
    });
    assert.equal(lookupRes.status, 500);
    assert.equal(lookupRes.headers["cache-control"], "no-store");
    assert.equal(lookupRes.body.ok, false);
    assert.equal(lookupRes.body.makes, "none");
    assert.equal(lookupRes.body.error, "internal verifier error");

    // 2. Failing redeemInvite
    const failingRedeemHandler = createAnvilConnectHandler({
      publicKeyPem: publicPem,
      sandboxConfig: baseSandbox,
      now: () => nowMs,
      accessStore: {
        async getCollaboratorRole() {
          return null;
        },
        async redeemInvite() {
          throw new Error("internal storage crash");
        },
      },
    });
    const redeemRes = await runDirectHandler(failingRedeemHandler, {
      method: "GET",
      url: `${REDEEM_PATH}?token=inv_tok_1`,
      headers: {
        [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: COLLAB_SUB, username: "bob" }),
      },
    });
    assert.equal(redeemRes.status, 500);
    assert.equal(redeemRes.body.ok, false);
    assert.equal(redeemRes.body.makes, "none");
    assert.equal(redeemRes.body.error, "internal verifier error");

    // 3. Failing onAdmit callback via plugin provider registration
    const plugin = createAnvilConnectPlugin({
      publicKeyPem: publicPem,
      sandboxConfig: baseSandbox,
      now: () => nowMs,
      async onAdmit() {
        throw new Error("session backend exploded");
      },
    });
    const admitRes = await runDirectHandler(plugin.provider.handleRequest, {
      method: "GET",
      url: SIGN_IN_PREFIX,
      headers: {
        [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: OWNER_SUB, username: "alice" }),
      },
    });
    assert.equal(admitRes.status, 500);
    assert.equal(admitRes.body.ok, false);
    assert.equal(admitRes.body.makes, "none");
    assert.equal(admitRes.body.error, "internal verifier error");
  });
});

describe("plugin.ts thin Pi Roam registration wiring", () => {
  it("registers anvil-connect provider in SignInProviders and delegates requests to server.ts", async () => {
    const dir = makeTempDir();
    try {
      const { privateKey, publicPem } = makeEd25519Pair();
      const nowMs = BASE_NOW_SEC * 1000;
      const { pubPath, sandboxPath } = writeFixtureFiles(dir, publicPem, {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
      });

      const providers = new Map();
      const plugin = register(
        {
          SignInProviders: {
            register(p) {
              providers.set(p.id, p);
            },
          },
        },
        {
          publicKeyPath: pubPath,
          sandboxConfigPath: sandboxPath,
          now: () => nowMs,
        },
      );

      assert.equal(plugin.id, PLUGIN_ID);
      assert.equal(plugin.providerId, PROVIDER_ID);
      assert.equal(providers.has(PROVIDER_ID), true);

      const registered = providers.get(PROVIDER_ID);
      assert.equal(registered.prefix, SIGN_IN_PREFIX);
      assert.equal(registered.adminOnly, false);
      assert.equal(registered.allowsInvites, true);

      const res = await registered.authenticateRequest({
        method: "GET",
        url: SIGN_IN_PREFIX,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {}),
        },
      });
      assert.equal(res.status, 200);
      assert.equal(res.body.ok, true);
      assert.equal(res.body.makes, "session");
      assert.equal(res.body.sub, OWNER_SUB);

      // Verify plugin.json metadata matches runtime constants.
      const manifest = JSON.parse(
        fs.readFileSync(
          path.join(path.dirname(new URL(import.meta.url).pathname), "plugin.json"),
          "utf8",
        ),
      );
      assert.equal(manifest.id, PLUGIN_ID);
      assert.equal(manifest.provides.signInProvider, PROVIDER_ID);
      assert.equal(manifest.provides.signInPrefix, SIGN_IN_PREFIX);
      assert.equal(manifest.provides.redeemPath, REDEEM_PATH);

      // Verify package.json has zero external dependencies.
      const pkg = JSON.parse(
        fs.readFileSync(
          path.join(path.dirname(new URL(import.meta.url).pathname), "package.json"),
          "utf8",
        ),
      );
      assert.equal(pkg.type, "module");
      assert.equal(pkg.dependencies, undefined);
      assert.equal(pkg.devDependencies, undefined);

      // Verify admin_only plugin exposes allowsInvites: false.
      const adminPlugin = createAnvilConnectPlugin({
        publicKeyPem: publicPem,
        sandboxConfig: {
          sandbox_id: "operator",
          owner_principal: ADMIN_SUB,
          owner_username: "operator",
          public_origin: PUBLIC_ORIGIN,
          admin_only: true,
        },
        now: () => nowMs,
      });
      assert.equal(adminPlugin.provider.adminOnly, true);
      assert.equal(adminPlugin.provider.allowsInvites, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("T709 hardening: FileAccessStore, owner invite preservation, POST body cap/drain, and theme.css", () => {
  it("persists invites and collaborators with mode 0600, prunes expired invites, rejects symlinks, and survives plugin restart", async () => {
    const dir = makeTempDir();
    try {
      const { privateKey, publicPem } = makeEd25519Pair();
      let nowMs = BASE_NOW_SEC * 1000;
      const { pubPath, sandboxPath } = writeFixtureFiles(dir, publicPem, {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
      });
      const storePath = path.join(dir, "state", "anvil-connect-access.json");

      assert.equal(
        DEFAULT_ACCESS_STORE_PATH,
        "/sandbox/data/d/anvil-connect-access.json",
      );

      // Boot 1: create one active invite and one short-lived invite, then redeem active invite.
      const plugin1 = createAnvilConnectPlugin({
        publicKeyPath: pubPath,
        sandboxConfigPath: sandboxPath,
        accessStorePath: storePath,
        now: () => nowMs,
      });
      assert.ok(plugin1.runtime.accessStore instanceof FileAccessStore);
      const store1 = plugin1.runtime.accessStore;
      const activeInvite = store1.createInvite({
        role: "member",
        expiresAtMs: nowMs + 120_000,
      });
      const expiringInvite = store1.createInvite({
        role: "member",
        expiresAtMs: nowMs + 10_000,
      });

      // Verify 0600 file mode and zero leftover temp files.
      const st = fs.statSync(storePath);
      assert.equal(st.mode & 0o777, 0o600);
      const entries = fs.readdirSync(path.dirname(storePath));
      assert.deepEqual(entries, ["anvil-connect-access.json"]);

      // Collaborator redeems activeInvite.
      const redeemRes = await plugin1.runtime.authenticateRequest({
        method: "GET",
        url: `${REDEEM_PATH}?token=${encodeURIComponent(activeInvite.token)}`,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
            sub: COLLAB_SUB,
            username: "bob",
            role: "member",
          }),
        },
      });
      assert.equal(redeemRes.status, 200);
      assert.equal(redeemRes.body.access, "collaborator");
      assert.equal(redeemRes.body.redeemed, true);

      // Advance clock past expiringInvite expiry and simulate plugin restart.
      nowMs += 15_000;
      const plugin2 = createAnvilConnectPlugin({
        publicKeyPath: pubPath,
        sandboxConfigPath: sandboxPath,
        accessStorePath: storePath,
        now: () => nowMs,
      });
      const store2 = plugin2.runtime.accessStore;
      assert.ok(store2 instanceof FileAccessStore);

      // Expired invite was pruned on restart (and from persisted JSON).
      assert.equal(
        store2.listInvites().some((inv) => inv.token === expiringInvite.token),
        false,
      );
      const persisted = JSON.parse(fs.readFileSync(storePath, "utf8"));
      assert.equal(
        persisted.invites.some((inv) => inv.token === expiringInvite.token),
        false,
      );

      // Collaborator survives restart and signs in cleanly without invite token.
      const collabRes = await plugin2.runtime.authenticateRequest({
        method: "GET",
        url: SIGN_IN_PREFIX,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(
            privateKey,
            {
              sub: COLLAB_SUB,
              username: "bob",
              role: "member",
            },
            BASE_NOW_SEC + 15,
          ),
        },
      });
      assert.equal(collabRes.status, 200);
      assert.equal(collabRes.body.ok, true);
      assert.equal(collabRes.body.access, "collaborator");
      assert.equal(collabRes.body.sub, COLLAB_SUB);

      // Rejects symlinked access store file and symlinked parent directory.
      const fileLink = path.join(dir, "access-link.json");
      const dirLink = path.join(dir, "state-link");
      fs.symlinkSync(storePath, fileLink);
      fs.symlinkSync(path.dirname(storePath), dirLink);

      assert.throws(
        () => new FileAccessStore("alice", fileLink, () => nowMs),
        (err) =>
          err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.throws(
        () =>
          new FileAccessStore(
            "alice",
            path.join(dirLink, "anvil-connect-access.json"),
            () => nowMs,
          ),
        (err) =>
          err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.throws(
        () =>
          new FileAccessStore("alice", `${dir}/../escape.json`, () => nowMs),
        (err) =>
          err instanceof AriVerificationError && err.code === "invalid_config",
      );
      // Rejects sandbox_id mismatch on load fail-closed.
      assert.throws(
        () => new FileAccessStore("bob", storePath, () => nowMs),
        (err) =>
          err instanceof AriVerificationError && err.code === "invalid_config",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("short-circuits owner admission before redeemInvite so single-use invite uses stays 0 for the invitee", async () => {
    const dir = makeTempDir();
    const { privateKey, publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const storePath = path.join(dir, "anvil-connect-access.json");
    const store = new FileAccessStore("alice", storePath, () => nowMs);
    const invite = store.createInvite({
      role: "member",
      maxUses: 1,
      expiresAtMs: nowMs + 60_000,
    });

    const { server } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
        admin_only: false,
      },
      accessStore: store,
      now: () => nowMs,
    });

    try {
      // 1. Owner visits their own single-use invite URL.
      const ownerRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: {
            [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
              sub: OWNER_SUB,
              username: "alice",
              role: "member",
            }),
          },
        },
      );
      assert.equal(ownerRes.status, 200);
      assert.equal(ownerRes.body.ok, true);
      assert.equal(ownerRes.body.access, "owner");
      assert.equal(ownerRes.body.is_owner, true);
      assert.equal(ownerRes.body.redeemed, false);

      // Invite uses MUST remain 0 on disk and in memory.
      const afterOwner = store.listInvites().find((i) => i.token === invite.token);
      assert.ok(afterOwner);
      assert.equal(afterOwner.uses, 0);

      // 2. Actual invitee redeems the single-use invite successfully.
      const inviteeRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: {
            [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
              sub: COLLAB_SUB,
              username: "bob",
              role: "member",
            }),
          },
        },
      );
      assert.equal(inviteeRes.status, 200);
      assert.equal(inviteeRes.body.ok, true);
      assert.equal(inviteeRes.body.access, "collaborator");
      assert.equal(inviteeRes.body.is_owner, false);
      assert.equal(inviteeRes.body.redeemed, true);

      const afterInvitee = store.listInvites().find((i) => i.token === invite.token);
      assert.ok(afterInvitee);
      assert.equal(afterInvitee.uses, 1);

      // 3. Subsequent uninvited caller cannot reuse the exhausted invite.
      const exhaustedRes = await httpRequest(
        server,
        `${REDEEM_PATH}?token=${encodeURIComponent(invite.token)}`,
        {
          headers: {
            [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
              sub: UNINVITED_SUB,
              username: "eve",
              role: "member",
            }),
          },
        },
      );
      assert.equal(exhaustedRes.status, 403);
      assert.equal(exhaustedRes.body.code, "invalid_invite");
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("caps and drains POST bodies at 4 KiB without corrupting HTTP/1.1 keep-alive connections", async () => {
    const { privateKey, publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const { server } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
        admin_only: false,
      },
      now: () => nowMs,
    });
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });

    try {
      assert.equal(MAX_POST_BODY_BYTES, 4096);

      // 1. Exact 4 KiB POST body drains cleanly and keeps the connection healthy.
      const okBody = Buffer.alloc(MAX_POST_BODY_BYTES, 0x61);
      const okPostRes = await httpRequest(server, SIGN_IN_PREFIX, {
        method: "POST",
        agent,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: OWNER_SUB }),
          "content-type": "application/octet-stream",
          "content-length": String(okBody.length),
        },
        body: okBody,
      });
      assert.equal(okPostRes.status, 200);
      assert.equal(okPostRes.body.ok, true);

      // 2. Subsequent GET on the same keep-alive connection succeeds cleanly.
      const followUpRes = await httpRequest(server, SIGN_IN_PREFIX, {
        method: "GET",
        agent,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: OWNER_SUB }),
        },
      });
      assert.equal(followUpRes.status, 200);
      assert.equal(followUpRes.body.ok, true);

      // 3. Oversized POST with Content-Length > 4 KiB returns 413 cleanly.
      const bigBody = Buffer.alloc(MAX_POST_BODY_BYTES + 1024, 0x62);
      const tooLargeRes = await httpRequest(server, SIGN_IN_PREFIX, {
        method: "POST",
        agent,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: OWNER_SUB }),
          "content-type": "application/octet-stream",
          "content-length": String(bigBody.length),
        },
        body: bigBody,
      });
      assert.equal(tooLargeRes.status, 413);
      assert.equal(tooLargeRes.headers.connection, "close");
      assert.equal(tooLargeRes.body.ok, false);
      assert.equal(tooLargeRes.body.makes, "none");
      assert.equal(tooLargeRes.body.code, "payload_too_large");

      // 4. Oversized chunked POST (no Content-Length) returns 413 cleanly.
      const chunkedRes = await httpRequest(server, SIGN_IN_PREFIX, {
        method: "POST",
        agent,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: OWNER_SUB }),
          "transfer-encoding": "chunked",
        },
        body: [
          Buffer.alloc(2048, 0x63),
          Buffer.alloc(2048, 0x63),
          Buffer.alloc(256, 0x63),
        ],
      });
      assert.equal(chunkedRes.status, 413);
      assert.equal(chunkedRes.headers.connection, "close");
      assert.equal(chunkedRes.body.code, "payload_too_large");

      // 5. Follow-up request on the same keep-alive agent succeeds with zero corruption.
      const afterOversizedRes = await httpRequest(server, SIGN_IN_PREFIX, {
        method: "GET",
        agent,
        headers: {
          [ARI1_HEADER_NAME]: signAri1Claims(privateKey, { sub: OWNER_SUB }),
        },
      });
      assert.equal(afterOversizedRes.status, 200);
      assert.equal(afterOversizedRes.body.ok, true);
    } finally {
      agent.destroy();
      server.close();
    }
  });

  it("serves /_pi-roam/plugins/anvil-bench-shell/theme.css safely with text/css and blocks symlinks/non-GET methods", async () => {
    const dir = makeTempDir();
    const { publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    const baseSandbox = {
      sandbox_id: "alice",
      owner_principal: OWNER_SUB,
      owner_username: "alice",
      public_origin: PUBLIC_ORIGIN,
      admin_only: false,
    };

    const { server: bundledServer } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: baseSandbox,
      now: () => nowMs,
    });

    const realTheme = path.join(dir, "theme.css");
    fs.writeFileSync(realTheme, ":root { --anvil-test: #f5ad35; }\n", {
      mode: 0o444,
    });
    const symlinkTheme = path.join(dir, "theme-link.css");
    fs.symlinkSync(realTheme, symlinkTheme);

    const { server: symlinkServer } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: baseSandbox,
      themeCssPath: symlinkTheme,
      now: () => nowMs,
    });

    const { server: missingServer } = createAnvilConnectServer({
      publicKeyPem: publicPem,
      sandboxConfig: baseSandbox,
      themeCssPath: path.join(dir, "missing-theme.css"),
      now: () => nowMs,
    });

    try {
      assert.equal(
        THEME_CSS_PATH,
        "/_pi-roam/plugins/anvil-bench-shell/theme.css",
      );

      // 1. GET bundled theme.css succeeds without identity header.
      const cssRes = await httpRequestRaw(bundledServer, THEME_CSS_PATH);
      assert.equal(cssRes.status, 200);
      assert.equal(
        cssRes.headers["content-type"],
        "text/css; charset=utf-8",
      );
      assert.equal(cssRes.headers["x-content-type-options"], "nosniff");
      assert.ok(cssRes.raw.length > 0);
      assert.ok(cssRes.raw.includes("#f5ad35"));

      // 2. HEAD returns 200 with matching Content-Length and empty body.
      const headRes = await httpRequestRaw(bundledServer, THEME_CSS_PATH, {
        method: "HEAD",
      });
      assert.equal(headRes.status, 200);
      assert.equal(
        headRes.headers["content-type"],
        "text/css; charset=utf-8",
      );
      assert.equal(
        headRes.headers["content-length"],
        cssRes.headers["content-length"],
      );
      assert.equal(headRes.raw, "");

      // 3. POST to theme.css returns 405 Method Not Allowed.
      const postRes = await httpRequest(bundledServer, THEME_CSS_PATH, {
        method: "POST",
        headers: { "content-length": "0" },
      });
      assert.equal(postRes.status, 405);
      assert.equal(postRes.headers.allow, "GET, HEAD");
      assert.equal(postRes.body.code, "method_not_allowed");

      // 4. Symlinked themeCssPath fails closed with 403 symlink_forbidden.
      const linkRes = await httpRequest(symlinkServer, THEME_CSS_PATH);
      assert.equal(linkRes.status, 403);
      assert.equal(linkRes.body.code, "symlink_forbidden");
      assert.equal(linkRes.body.makes, "none");

      // 5. Missing themeCssPath returns 404 not_found.
      const missingRes = await httpRequest(missingServer, THEME_CSS_PATH);
      assert.equal(missingRes.status, 404);
      assert.equal(missingRes.body.code, "not_found");
    } finally {
      bundledServer.close();
      symlinkServer.close();
      missingServer.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rolls back FileAccessStore in-memory state when persist() fails and reports expired invites consistently", () => {
    const dir = makeTempDir();
    try {
      let nowMs = BASE_NOW_SEC * 1000;
      const storePath = path.join(dir, "anvil-connect-access.json");
      const store = new FileAccessStore("alice", storePath, () => nowMs);
      store.addCollaborator(COLLAB_SUB, "member", "bob");
      const invite = store.createInvite({
        role: "member",
        maxUses: 1,
        expiresAtMs: nowMs + 60_000,
      });
      const expiringInvite = store.createInvite({
        role: "member",
        maxUses: 1,
        expiresAtMs: nowMs + 5_000,
      });

      // Expired invite returns "invite token expired" (matching InMemoryAccessStore) and prunes from disk.
      nowMs += 10_000;
      const expiredResult = store.redeemInvite(expiringInvite.token, {
        v: 1,
        sandbox_id: "alice",
        sub: UNINVITED_SUB,
        username: "eve",
        role: "member",
        iat: BASE_NOW_SEC + 10,
        exp: BASE_NOW_SEC + 40,
        jti: randomJti(),
      });
      assert.equal(expiredResult.ok, false);
      assert.equal(expiredResult.error, "invite token expired");
      assert.equal(
        store.listInvites().some((i) => i.token === expiringInvite.token),
        false,
      );

      // Simulate persist() failure by replacing the store file with a symlink (rejected fail-closed).
      const decoy = path.join(dir, "decoy.json");
      fs.writeFileSync(decoy, "{}", { mode: 0o600 });
      fs.unlinkSync(storePath);
      fs.symlinkSync(decoy, storePath);

      // 1. addCollaborator rolls back on persist failure.
      assert.throws(
        () => store.addCollaborator(UNINVITED_SUB, "member", "eve"),
        (err) =>
          err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.equal(store.hasCollaborator(UNINVITED_SUB), false);

      // 2. revokeCollaborator rolls back so retry remains possible.
      assert.throws(
        () => store.revokeCollaborator(COLLAB_SUB),
        (err) =>
          err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.equal(store.hasCollaborator(COLLAB_SUB), true);

      // 3. createInvite rolls back on persist failure.
      assert.throws(
        () => store.createInvite({ token: "unpersisted-token" }),
        (err) =>
          err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.equal(
        store.listInvites().some((i) => i.token === "unpersisted-token"),
        false,
      );

      // 4. redeemInvite rolls back uses and collaborator state on persist failure.
      assert.throws(
        () =>
          store.redeemInvite(invite.token, {
            v: 1,
            sandbox_id: "alice",
            sub: UNINVITED_SUB,
            username: "eve",
            role: "member",
            iat: BASE_NOW_SEC + 10,
            exp: BASE_NOW_SEC + 40,
            jti: randomJti(),
          }),
        (err) =>
          err instanceof AriVerificationError && err.code === "symlink_forbidden",
      );
      assert.equal(store.hasCollaborator(UNINVITED_SUB), false);
      const rolledBackInvite = store.listInvites().find((i) => i.token === invite.token);
      assert.ok(rolledBackInvite);
      assert.equal(rolledBackInvite.uses, 0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ignores prematurely aborted POST requests without calling authenticateRequest, redeemInvite, or onAdmit", async () => {
    const { privateKey, publicPem } = makeEd25519Pair();
    const nowMs = BASE_NOW_SEC * 1000;
    let redeemCalls = 0;
    let admitCalls = 0;
    const runtime = new AnvilConnectRuntime({
      publicKeyPem: publicPem,
      sandboxConfig: {
        sandbox_id: "alice",
        owner_principal: OWNER_SUB,
        owner_username: "alice",
        public_origin: PUBLIC_ORIGIN,
        admin_only: false,
      },
      now: () => nowMs,
      accessStore: {
        getCollaboratorRole() {
          return null;
        },
        redeemInvite() {
          redeemCalls += 1;
          return { ok: true, role: "member" };
        },
      },
      onAdmit() {
        admitCalls += 1;
      },
    });

    const abortedReq = Object.assign(new EventEmitter(), {
      method: "POST",
      url: `${REDEEM_PATH}?token=inv_abort_1`,
      headers: {
        [ARI1_HEADER_NAME]: signAri1Claims(privateKey, {
          sub: COLLAB_SUB,
          username: "bob",
        }),
        "content-length": "512",
      },
      readableEnded: false,
      complete: false,
      resume() {},
    });

    let ended = false;
    let statusWritten = false;
    const res = {
      headersSent: false,
      writableEnded: false,
      writeHead() {
        statusWritten = true;
        this.headersSent = true;
      },
      end() {
        ended = true;
        this.writableEnded = true;
      },
    };

    const handlePromise = runtime.handleRequest(abortedReq, res);
    abortedReq.emit("data", Buffer.from("partial"));
    abortedReq.emit("close");
    await handlePromise;

    assert.equal(ended, true);
    assert.equal(statusWritten, false);
    assert.equal(redeemCalls, 0);
    assert.equal(admitCalls, 0);
  });
});
