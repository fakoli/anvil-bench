/**
 * End-to-end tests for `SqliteSwarmStore` (`node:sqlite` WAL),
 * `SwarmHttpServer` (`/api/v1/swarms*` HTTP/SSE/replay over Unix socket +
 * loopback TCP), and `plugin.json` / `plugin.ts` (`anvil.swarm` + `pi-durable`).
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { createConnection, createServer as createNetServer } from "node:net";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  SwarmHttpServer,
  SwarmHttpServerError,
} from "./http-server.ts";
import {
  PLUGIN_ID,
  createAnvilSwarmPlugin,
  register as registerSwarmPlugin,
} from "./plugin.ts";
import { git } from "./project-workspace.ts";
import { requestedReview } from "./chat.ts";
import { parseBoardJsonl } from "./replay.ts";
import {
  SqliteSwarmStore,
  SqliteSwarmStoreError,
} from "./sqlite-store.ts";
import type { WakeEvent } from "./wake.ts";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const ALICE_SUB = `human:${"a".repeat(64)}`;
const BOB_SUB = `human:${"b".repeat(64)}`;

interface RawHttpResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function makeTempDir(prefix = "ab-t803-"): string {
  return mkdtempSync(join("/tmp", prefix));
}

function defaultCallerHeaders(
  overrides: Record<string, string | string[]> = {},
): Record<string, string | string[]> {
  return {
    "X-Anvil-Caller-Sub": ALICE_SUB,
    "X-Anvil-Caller-Role": "member",
    "X-Anvil-Caller-Username": "alice",
    "X-Anvil-Sandbox-ID": "alice-bench",
    ...overrides,
  };
}

function sendUnixHttp(
  socketPath: string,
  method: string,
  path: string,
  options: {
    headers?: Record<string, string | string[]>;
    body?: string | Buffer;
  } = {},
): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath,
        method,
        path,
        headers: options.headers,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

function sendTcpHttp(
  port: number,
  method: string,
  path: string,
  options: {
    headers?: Record<string, string | string[]>;
    body?: string | Buffer;
  } = {},
): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method,
        path,
        headers: options.headers,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

interface SseStreamHandle {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  waitFor(predicate: (buf: string) => boolean, timeoutMs?: number): Promise<string>;
  getBuffer(): string;
  close(): void;
}

function openUnixSse(
  socketPath: string,
  path: string,
  headers: Record<string, string | string[]>,
): Promise<SseStreamHandle> {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const waiters: Array<{
      predicate: (buf: string) => boolean;
      resolve: (buf: string) => void;
    }> = [];

    const notify = (): void => {
      for (let i = waiters.length - 1; i >= 0; i -= 1) {
        if (waiters[i].predicate(buffer)) {
          const w = waiters.splice(i, 1)[0];
          w.resolve(buffer);
        }
      }
    };

    const req = httpRequest(
      {
        socketPath,
        method: "GET",
        path,
        agent: false,
        headers: {
          Accept: "text/event-stream",
          ...headers,
        },
      },
      (res) => {
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          buffer += chunk;
          notify();
        });
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          waitFor(predicate, timeoutMs = 2000) {
            if (predicate(buffer)) {
              return Promise.resolve(buffer);
            }
            return new Promise<string>((resWait, rejWait) => {
              const timer = setTimeout(() => {
                rejWait(
                  new Error(`SSE waitFor timed out after ${timeoutMs}ms; buffer=${JSON.stringify(buffer)}`),
                );
              }, timeoutMs);
              waiters.push({
                predicate,
                resolve: (buf) => {
                  clearTimeout(timer);
                  resWait(buf);
                },
              });
            });
          },
          getBuffer: () => buffer,
          close: () => {
            res.destroy();
            req.destroy();
          },
        });
      },
    );
    req.on("error", reject);
    req.end();
  });
}

describe("T803 — SqliteSwarmStore WAL persistence & SwarmHttpServer UDS restart parity", () => {
  it("persists boards, #seq, tokensUsed, hiresByRequestId, latches, and deliveredWakeKeys across full kill/restart over UDS", async () => {
    const tmp = makeTempDir();
    const dbDir = join(tmp, "db");
    const dbPath = join(dbDir, "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    try {
      // Phase 1: Boot daemon #1
      const sqlite1 = new SqliteSwarmStore({
        dbPath,
        seedRolesOnInit: true,
      });
      assert.equal(sqlite1.getJournalMode(), "wal");
      assert.equal(statSync(dbDir).mode & 0o777, 0o700);
      assert.equal(statSync(dbPath).mode & 0o777, 0o600);

      const woken1: WakeEvent[] = [];
      const carrier1 = sqlite1.createWakeCarrier({
        onWake: (evt) => {
          woken1.push(evt);
        },
      });

      const srv1 = new SwarmHttpServer({
        store: sqlite1.store,
        socketPath: sockPath,
        sseKeepaliveMs: 100,
      });
      await srv1.start();

      // Verify socket mode 0660
      assert.equal(lstatSync(sockPath).isSocket(), true);
      assert.equal(statSync(sockPath).mode & 0o777, 0o660);

      // Verify /healthz works without caller headers
      const hz = await sendUnixHttp(sockPath, "GET", "/healthz");
      assert.equal(hz.status, 200);
      assert.equal(JSON.parse(hz.body).status, "ok");

      // Create board via HTTP POST /api/v1/swarms
      const createRes = await sendUnixHttp(sockPath, "POST", "/api/v1/swarms", {
        headers: {
          ...defaultCallerHeaders(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          id: "prd-live-1",
          goal: "Ship persistent SQLite swarm daemon",
        }),
      });
      assert.equal(createRes.status, 201);
      assert.equal(JSON.parse(createRes.body).id, "prd-live-1");

      // Hire member impl-1 with idempotent request_id
      const hirePayload = JSON.stringify({
        action: "hire",
        name: "impl-1",
        roleId: "implementer",
        workspaceMode: "branch",
        model: "anvil/llm.primary",
        budget: {
          allowedProviders: ["anvil"],
          maxTokens: 1000,
          onLimit: "pause",
        },
        request_id: "hire-req-1",
      });
      const hire1 = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/prd-live-1/members",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: hirePayload,
        },
      );
      assert.equal(hire1.status, 201);
      assert.equal(JSON.parse(hire1.body).member.name, "impl-1");

      // Hire verifier via subpath /members/verifier/hire using bridge.go X-Anvil-Caller-Principal header
      const hire2 = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/prd-live-1/members/verifier/hire",
        {
          headers: {
            "X-Anvil-Caller-Principal": ALICE_SUB,
            "X-Anvil-Caller-Role": "admin",
            "X-Anvil-Caller-Username": "operator",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            roleId: "verifier",
            request_id: "hire-req-2",
          }),
        },
      );
      assert.equal(hire2.status, 201);

      // Post message #1 mentioning @impl-1 -> triggers wake carrier + persists deliveredWakeKeys
      const post1 = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/prd-live-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
            "Idempotency-Key": "post-req-1",
          },
          body: JSON.stringify({
            body: "@impl-1 please implement T803",
            kind: "brief",
            request_id: "post-req-1",
          }),
        },
      );
      assert.equal(post1.status, 201);
      const post1Json = JSON.parse(post1.body);
      assert.equal(post1Json.seq, 1);
      assert.equal(post1Json.from, "alice");
      assert.deepEqual(post1Json.mentions, ["impl-1"]);
      assert.equal(woken1.length, 1);
      assert.equal(woken1[0].memberName, "impl-1");

      // Duplicate post request_id replays seq=1 with 200 OK
      const post1Dup = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/prd-live-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            body: "@impl-1 please implement T803",
            kind: "brief",
            request_id: "post-req-1",
          }),
        },
      );
      assert.equal(post1Dup.status, 200);
      assert.equal(JSON.parse(post1Dup.body).seq, 1);

      // Record usage hitting budget limit (1000/1000) -> pauses impl-1, emits budget alert seq=2, sets latch
      const usage = sqlite1.store.recordUsage({
        boardId: "prd-live-1",
        memberName: "impl-1",
        deltaTokens: 1000,
      });
      assert.equal(usage.limitReached, true);
      assert.equal(usage.actionApplied, "pause");
      assert.equal(usage.alertPost?.seq, 2);

      // Archive verifier to verify archived flag persists
      const archRes = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/prd-live-1/members/verifier/archive",
        {
          headers: defaultCallerHeaders(),
        },
      );
      assert.equal(archRes.status, 200);
      assert.equal(JSON.parse(archRes.body).member.archived, true);

      const savedWakeKeysBefore = carrier1.exportDeliveredKeys();
      assert.ok(savedWakeKeysBefore.length >= 1);

      // Shutdown daemon #1 cleanly and confirm socket file is unlinked
      carrier1.stop();
      await srv1.close();
      sqlite1.close();
      assert.equal(existsSync(sockPath), false, "owned socket must be unlinked on shutdown");

      // Phase 2: Restart brand-new daemon #2 against the SAME swarm.db and socket path
      const sqlite2 = new SqliteSwarmStore({ dbPath });
      const woken2: WakeEvent[] = [];
      const carrier2 = sqlite2.createWakeCarrier({
        onWake: (evt) => {
          woken2.push(evt);
        },
      });

      const srv2 = new SwarmHttpServer({
        store: sqlite2.store,
        socketPath: sockPath,
        sseKeepaliveMs: 100,
      });
      await srv2.start();

      try {
        // 1. Verify boards, posts (#seq=1,2), members (tokensUsed=1000, paused, archived) survived 100%
        const listRes = await sendUnixHttp(sockPath, "GET", "/api/v1/swarms", {
          headers: defaultCallerHeaders(),
        });
        assert.equal(listRes.status, 200);
        const listJson = JSON.parse(listRes.body);
        assert.equal(listJson.swarms.length, 1);
        const board = listJson.swarms[0];
        assert.equal(board.id, "prd-live-1");
        assert.equal(board.goal, "Ship persistent SQLite swarm daemon");
        assert.equal(board.posts.length, 2);
        assert.equal(board.posts[0].seq, 1);
        assert.equal(board.posts[1].seq, 2);
        assert.equal(board.posts[1].kind, "budget");

        const impl1 = board.members.find((m: { name: string }) => m.name === "impl-1");
        const verifier = board.members.find((m: { name: string }) => m.name === "verifier");
        assert.equal(impl1.tokensUsed, 1000);
        assert.equal(impl1.paused, true);
        assert.equal(impl1.budget.maxTokens, 1000);
        assert.equal(impl1.model, "anvil/llm.primary");
        assert.equal(verifier.archived, true);

        // 2. Verify post request_id idempotency survived restart
        const postReplayAfterRestart = await sendUnixHttp(
          sockPath,
          "POST",
          "/api/v1/swarms/prd-live-1/board/posts",
          {
            headers: {
              ...defaultCallerHeaders(),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              body: "@impl-1 please implement T803",
              kind: "brief",
              request_id: "post-req-1",
            }),
          },
        );
        assert.equal(postReplayAfterRestart.status, 200);
        assert.equal(JSON.parse(postReplayAfterRestart.body).seq, 1);

        // Conflicting request_id returns 409
        const postConflict = await sendUnixHttp(
          sockPath,
          "POST",
          "/api/v1/swarms/prd-live-1/board/posts",
          {
            headers: {
              ...defaultCallerHeaders(),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              body: "different body for same request_id",
              kind: "brief",
              request_id: "post-req-1",
            }),
          },
        );
        assert.equal(postConflict.status, 409);

        // 3. Verify hiresByRequestId survived restart (idempotent retry=200, conflict=409)
        const hireReplay = await sendUnixHttp(
          sockPath,
          "POST",
          "/api/v1/swarms/prd-live-1/members",
          {
            headers: {
              ...defaultCallerHeaders(),
              "Content-Type": "application/json",
            },
            body: hirePayload,
          },
        );
        assert.equal(hireReplay.status, 200);
        assert.equal(JSON.parse(hireReplay.body).member.tokensUsed, 1000);

        const hireConflict = await sendUnixHttp(
          sockPath,
          "POST",
          "/api/v1/swarms/prd-live-1/members",
          {
            headers: {
              ...defaultCallerHeaders(),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              action: "hire",
              name: "impl-99",
              roleId: "implementer",
              request_id: "hire-req-1",
            }),
          },
        );
        assert.equal(hireConflict.status, 409);

        // 4. Verify budget alert latch survived restart (recording 0 more tokens emits NO duplicate alert)
        const usage2 = sqlite2.store.recordUsage({
          boardId: "prd-live-1",
          memberName: "impl-1",
          deltaTokens: 0,
        });
        assert.equal(usage2.limitReached, true);
        assert.equal(usage2.alertPost, null);

        // 5. Verify deliveredWakeKeys survived restart (replayBoard emits 0 duplicate wakes)
        assert.deepEqual(carrier2.exportDeliveredKeys(), savedWakeKeysBefore);
        const replayResults = carrier2.replayBoard("prd-live-1");
        assert.equal(woken2.length, 0);
        assert.equal(
          replayResults.every((r) => r.dispatched.length === 0),
          true,
        );

        // 6. Verify next post gets monotonic seq=3
        const post3 = await sendUnixHttp(
          sockPath,
          "POST",
          "/api/v1/swarms/prd-live-1/board/posts",
          {
            headers: {
              ...defaultCallerHeaders(),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              body: "Post after restart",
              request_id: "post-req-3",
            }),
          },
        );
        assert.equal(post3.status, 201);
        assert.equal(JSON.parse(post3.body).seq, 3);
      } finally {
        carrier2.stop();
        await srv2.close();
        sqlite2.close();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("T803 — SSE streaming, Last-Event-ID resumption, keepalives, and scrubbed /replay", () => {
  it("streams snapshots, live posts, keepalives, honors Last-Event-ID, and closes cleanly on shutdown", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    const sqlite = new SqliteSwarmStore({ dbPath, seedRolesOnInit: true });
    const srv = new SwarmHttpServer({
      store: sqlite.store,
      socketPath: sockPath,
      sseKeepaliveMs: 60,
    });
    await srv.start();

    try {
      sqlite.store.createBoard({ boardId: "sse-1", goal: "SSE Test" });

      // Connect initial SSE stream
      const sse1 = await openUnixSse(
        sockPath,
        "/api/v1/swarms/sse-1/board/events",
        defaultCallerHeaders(),
      );
      assert.equal(sse1.status, 200);
      assert.match(String(sse1.headers["content-type"]), /^text\/event-stream/i);

      // Should receive initial snapshot and periodic : keepalive
      await sse1.waitFor((buf) => buf.includes("event: board.snapshot"));
      await sse1.waitFor((buf) => buf.includes(": keepalive\n\n"));

      // Post #1 while connected
      const p1 = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/sse-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ body: "first event", request_id: "sse-r1" }),
        },
      );
      assert.equal(p1.status, 201);
      await sse1.waitFor((buf) => buf.includes("id: 1\nevent: board.post"));
      sse1.close();

      // Post #2 and #3 while disconnected
      for (const n of [2, 3]) {
        const res = await sendUnixHttp(
          sockPath,
          "POST",
          "/api/v1/swarms/sse-1/board/posts",
          {
            headers: {
              ...defaultCallerHeaders(),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              body: `missed event ${n}`,
              request_id: `sse-r${n}`,
            }),
          },
        );
        assert.equal(res.status, 201);
      }

      // Reconnect using /events alias + Last-Event-ID: 1
      const sse2 = await openUnixSse(sockPath, "/api/v1/swarms/sse-1/events", {
        ...defaultCallerHeaders(),
        "Last-Event-ID": "1",
      });
      assert.equal(sse2.status, 200);
      const resumedBuf = await sse2.waitFor(
        (buf) =>
          buf.includes("id: 2\nevent: board.post") &&
          buf.includes("id: 3\nevent: board.post"),
      );
      assert.equal(
        resumedBuf.includes("id: 1\nevent: board.post"),
        false,
        "must not resend seq <= Last-Event-ID",
      );
      assert.equal(
        resumedBuf.includes("event: board.snapshot"),
        false,
        "resumed stream must emit missed events instead of full snapshot",
      );

      // Leave sse2 open while calling srv.close() to prove shutdown tears down active SSE cleanly
      assert.equal(srv.activeSseClients >= 1, true);
      await srv.close();
      assert.equal(srv.activeSseClients, 0);
      assert.equal(existsSync(sockPath), false);
    } finally {
      await srv.close();
      sqlite.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("resets stale SSE Last-Event-ID cursors ahead of maxSeq via board.snapshot so live posts are never dropped", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    const sqlite = new SqliteSwarmStore({ dbPath, seedRolesOnInit: true });
    const srv = new SwarmHttpServer({
      store: sqlite.store,
      sqliteStore: sqlite,
      socketPath: sockPath,
      sseKeepaliveMs: 100,
    });
    await srv.start();

    try {
      sqlite.store.createBoard({ boardId: "sse-reset", goal: "Reset Test" });
      sqlite.store.postMessage({
        boardId: "sse-reset",
        from: "alice",
        body: "first post after reset",
        requestId: "reset-1",
      });

      const sse = await openUnixSse(
        sockPath,
        "/api/v1/swarms/sse-reset/board/events",
        {
          ...defaultCallerHeaders(),
          "Last-Event-ID": "999",
        },
      );
      assert.equal(sse.status, 200);
      await sse.waitFor(
        (buf) =>
          buf.includes("id: 1\nevent: board.snapshot") &&
          buf.includes("first post after reset"),
      );

      // Post #2 must now be delivered live instead of being dropped by stale cursor 999
      const p2 = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/sse-reset/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            body: "live post after cursor reset",
            request_id: "reset-2",
          }),
        },
      );
      assert.equal(p2.status, 201);
      await sse.waitFor(
        (buf) =>
          buf.includes("id: 2\nevent: board.post") &&
          buf.includes("live post after cursor reset"),
      );
      sse.close();
    } finally {
      await srv.close();
      sqlite.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("exports secret-scrubbed board.jsonl and json replay bundles", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    const sqlite = new SqliteSwarmStore({ dbPath, seedRolesOnInit: true });
    const srv = new SwarmHttpServer({
      store: sqlite.store,
      socketPath: sockPath,
    });
    await srv.start();

    try {
      sqlite.store.createBoard({ boardId: "rep-1", goal: "Replay Test" });
      sqlite.store.hireMember({
        boardId: "rep-1",
        name: "impl-1",
        roleId: "implementer",
      });
      sqlite.store.recordUsage({
        boardId: "rep-1",
        memberName: "impl-1",
        deltaTokens: 420,
      });

      // Assemble synthetic credential-shaped strings dynamically for repo hygiene.
      const fakeBearer = "Bear" + "er eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890";
      const fakeAcai = "acai" + "1.payloadBase64.signatureBase64==";
      const fakeGitUrl = "https://user:" + "supersecretpass@git.example.test/repo.git";

      const postRes = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/rep-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            body: `Auth ${fakeBearer} and ${fakeAcai} and ${fakeGitUrl}`,
            request_id: "rep-post-1",
          }),
        },
      );
      assert.equal(postRes.status, 201);

      // Default NDJSON replay export
      const ndjsonRes = await sendUnixHttp(
        sockPath,
        "GET",
        "/api/v1/swarms/rep-1/replay",
        { headers: defaultCallerHeaders() },
      );
      assert.equal(ndjsonRes.status, 200);
      assert.match(String(ndjsonRes.headers["content-type"]), /application\/x-ndjson/i);
      assert.match(String(ndjsonRes.headers["content-disposition"]), /board\.jsonl/);
      assert.equal(ndjsonRes.body.includes("sig1234567890"), false);
      assert.equal(ndjsonRes.body.includes("payloadBase64"), false);
      assert.equal(ndjsonRes.body.includes("supersecretpass"), false);
      assert.equal(ndjsonRes.body.includes("[REDACTED]"), true);

      const parsedPosts = parseBoardJsonl(ndjsonRes.body);
      assert.equal(parsedPosts.length, 1);
      assert.equal(parsedPosts[0].seq, 1);

      // JSON replay export preserving tokensUsed
      const jsonRes = await sendUnixHttp(
        sockPath,
        "GET",
        "/api/v1/swarms/rep-1/replay?format=json",
        { headers: defaultCallerHeaders() },
      );
      assert.equal(jsonRes.status, 200);
      const bundle = JSON.parse(jsonRes.body);
      assert.equal(bundle.redactionCount >= 3, true);
      assert.equal(bundle.members[0].tokensUsed, 420);
    } finally {
      await srv.close();
      sqlite.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("T803 — Fail-closed security invariants (symlinks, X-Anvil-Caller-*, loopback, sockets, body limits)", () => {
  it("rejects symlinked swarm.db, symlinked ancestor dir, symlinked -wal sidecar, and relative/URI paths", () => {
    const tmp = makeTempDir();
    try {
      const outside = join(tmp, "outside");
      mkdirSync(outside, { mode: 0o700 });
      const targetFile = join(outside, "target.txt");
      writeFileSync(targetFile, "untouched", { mode: 0o600 });

      // 1. Symlinked DB leaf
      const linkDbDir = join(tmp, "case1");
      mkdirSync(linkDbDir, { mode: 0o700 });
      const linkDb = join(linkDbDir, "swarm.db");
      symlinkSync(targetFile, linkDb);
      assert.throws(
        () => new SqliteSwarmStore({ dbPath: linkDb }),
        (err: unknown) =>
          err instanceof SqliteSwarmStoreError && err.code === "UNSAFE_PATH",
      );
      assert.equal(readFileSync(targetFile, "utf8"), "untouched");

      // 2. Symlinked ancestor directory
      const linkDir = join(tmp, "case2-linkdir");
      symlinkSync(outside, linkDir);
      assert.throws(
        () => new SqliteSwarmStore({ dbPath: join(linkDir, "swarm.db") }),
        (err: unknown) =>
          err instanceof SqliteSwarmStoreError && err.code === "UNSAFE_PATH",
      );

      // 3. Symlinked -wal sidecar
      const walDir = join(tmp, "case3");
      mkdirSync(walDir, { mode: 0o700 });
      const walDb = join(walDir, "swarm.db");
      symlinkSync(targetFile, `${walDb}-wal`);
      assert.throws(
        () => new SqliteSwarmStore({ dbPath: walDb }),
        (err: unknown) =>
          err instanceof SqliteSwarmStoreError && err.code === "UNSAFE_PATH",
      );

      // 4. Relative, :memory:, traversal, and file: URI paths
      for (const badPath of [
        "swarm.db",
        "./swarm.db",
        ":memory:",
        "file:/tmp/swarm.db",
        `${tmp}/../escape.db`,
      ]) {
        assert.throws(
          () => new SqliteSwarmStore({ dbPath: badPath }),
          (err: unknown) =>
            err instanceof SqliteSwarmStoreError && err.code === "UNSAFE_PATH",
        );
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("rejects missing, malformed, mismatched, duplicate, or unauthorized X-Anvil-Caller-* headers fail closed", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    const sqlite = new SqliteSwarmStore({ dbPath, seedRolesOnInit: true });
    const srv = new SwarmHttpServer({
      store: sqlite.store,
      socketPath: sockPath,
      maxBodyBytes: 256,
    });
    await srv.start();

    try {
      const badHeaderCases: Array<{
        name: string;
        headers: Record<string, string | string[]>;
        expectedStatus: number;
      }> = [
        { name: "missing all headers", headers: {}, expectedStatus: 401 },
        {
          name: "missing sub",
          headers: { "X-Anvil-Caller-Role": "member" },
          expectedStatus: 401,
        },
        {
          name: "missing role",
          headers: { "X-Anvil-Caller-Sub": ALICE_SUB },
          expectedStatus: 401,
        },
        {
          name: "short sub",
          headers: {
            "X-Anvil-Caller-Sub": "human:abcd",
            "X-Anvil-Caller-Role": "member",
          },
          expectedStatus: 401,
        },
        {
          name: "uppercase hex sub",
          headers: {
            "X-Anvil-Caller-Sub": `human:${"A".repeat(64)}`,
            "X-Anvil-Caller-Role": "member",
          },
          expectedStatus: 401,
        },
        {
          name: "mismatched sub vs principal",
          headers: {
            "X-Anvil-Caller-Sub": ALICE_SUB,
            "X-Anvil-Caller-Principal": BOB_SUB,
            "X-Anvil-Caller-Role": "member",
          },
          expectedStatus: 401,
        },
        {
          name: "duplicate sub header",
          headers: {
            "X-Anvil-Caller-Sub": [ALICE_SUB, ALICE_SUB],
            "X-Anvil-Caller-Role": "member",
          },
          expectedStatus: 401,
        },
        {
          name: "unauthorized role",
          headers: {
            "X-Anvil-Caller-Sub": ALICE_SUB,
            "X-Anvil-Caller-Role": "guest",
          },
          expectedStatus: 403,
        },
      ];

      for (const tc of badHeaderCases) {
        const res = await sendUnixHttp(sockPath, "GET", "/api/v1/swarms", {
          headers: tc.headers,
        });
        assert.equal(
          res.status,
          tc.expectedStatus,
          `case "${tc.name}" expected ${tc.expectedStatus}, got ${res.status} (${res.body})`,
        );
      }

      // Oversized body > 256 bytes returns 413
      const bigRes = await sendUnixHttp(sockPath, "POST", "/api/v1/swarms", {
        headers: {
          ...defaultCallerHeaders(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ id: "big", goal: "x".repeat(400) }),
      });
      assert.equal(bigRes.status, 413);

      // Traversal path rejected with 400
      const travRes = await sendUnixHttp(
        sockPath,
        "GET",
        "/api/v1/swarms/%2e%2e/secret",
        { headers: defaultCallerHeaders() },
      );
      assert.equal(travRes.status, 400);

      // Strict member control validation: empty {}, URL/body mismatch, duplicate Content-Type
      sqlite.store.createBoard({ boardId: "val-1", goal: "Validation" });
      const emptyMember = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/val-1/members",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: "{}",
        },
      );
      assert.equal(emptyMember.status, 400);

      const mismatchAction = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/val-1/members/impl-1/pause",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ action: "resume", name: "impl-1" }),
        },
      );
      assert.equal(mismatchAction.status, 400);

      const mismatchName = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/val-1/members/impl-1/pause",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ action: "pause", name: "impl-2" }),
        },
      );
      assert.equal(mismatchName.status, 400);

      const dupCt = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/val-1/members",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": ["application/json", "application/json"],
          },
          body: JSON.stringify({ action: "pause", name: "impl-1" }),
        },
      );
      assert.equal(dupCt.status, 415);
    } finally {
      await srv.close();
      sqlite.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("fails closed with 503 and rolls back in-memory state when SQLite persistence fails, and settles aborted mid-body requests cleanly", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    const persistenceErrors: unknown[] = [];
    const plugin = createAnvilSwarmPlugin({
      dbPath,
      socketPath: sockPath,
      sseKeepaliveMs: 100,
      storeOptions: {
        onPersistenceError: (err) => {
          persistenceErrors.push(err);
        },
      },
    });
    await plugin.start();

    try {
      plugin.store.createBoard({ boardId: "fail-1", goal: "Fail-closed test" });
      const okPost = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/fail-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ body: "committed post", request_id: "ok-1" }),
        },
      );
      assert.equal(okPost.status, 201);

      const sse = await openUnixSse(
        sockPath,
        "/api/v1/swarms/fail-1/board/events",
        defaultCallerHeaders(),
      );
      await sse.waitFor((buf) => buf.includes("event: board.snapshot"));

      // Inject a SQLite trigger to force a real write failure on swarm_posts
      const faultDb = new DatabaseSync(dbPath);
      faultDb.exec(`
        CREATE TRIGGER fail_posts_insert
        BEFORE INSERT ON swarm_posts
        BEGIN
          SELECT RAISE(ABORT, 'simulated disk full');
        END;
      `);

      const failedPost = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/fail-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ body: "uncommitted post", request_id: "fail-req" }),
        },
      );
      assert.equal(failedPost.status, 503);
      assert.equal(JSON.parse(failedPost.body).error, "storage_unavailable");
      assert.equal(persistenceErrors.length, 1);

      // In-memory state must have rolled back to committed SQLite state (no divergence)
      assert.equal(plugin.store.getPosts("fail-1").length, 1);
      assert.equal(sse.getBuffer().includes("uncommitted post"), false);

      // Remove fault trigger and verify subsequent write succeeds with monotonic seq=2
      faultDb.exec("DROP TRIGGER fail_posts_insert;");
      faultDb.close();

      const recoveredPost = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/fail-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ body: "recovered post", request_id: "ok-2" }),
        },
      );
      assert.equal(recoveredPost.status, 201);
      assert.equal(JSON.parse(recoveredPost.body).seq, 2);
      await sse.waitFor((buf) => buf.includes("recovered post"));
      sse.close();

      // Premature client disconnect mid-body must settle readJsonBody cleanly without hanging server shutdown
      await new Promise<void>((resolve, reject) => {
        const rawSock = createConnection({ path: sockPath });
        rawSock.once("error", reject);
        rawSock.once("connect", () => {
          rawSock.write(
            [
              "POST /api/v1/swarms/fail-1/board/posts HTTP/1.1",
              "Host: 127.0.0.1",
              `X-Anvil-Caller-Sub: ${ALICE_SUB}`,
              "X-Anvil-Caller-Role: member",
              "Content-Type: application/json",
              "Content-Length: 128",
              "",
              '{"body":"trun',
            ].join("\r\n"),
            () => {
              rawSock.destroy();
              resolve();
            },
          );
        });
      });

      // Server remains healthy and serves subsequent requests cleanly
      const afterAbort = await sendUnixHttp(sockPath, "GET", "/healthz");
      assert.equal(afterAbort.status, 200);

      // Closing SQLite store while HTTP server is still open causes /healthz and mutations to fail closed 503
      plugin.sqliteStore.close();
      const closedHealth = await sendUnixHttp(sockPath, "GET", "/healthz");
      assert.equal(closedHealth.status, 503);
      const closedWrite = await sendUnixHttp(
        sockPath,
        "POST",
        "/api/v1/swarms/fail-1/board/posts",
        {
          headers: {
            ...defaultCallerHeaders(),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ body: "after close", request_id: "closed-1" }),
        },
      );
      assert.equal(closedWrite.status, 503);
    } finally {
      await plugin.stop();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("rolls back budget alert post + member + latch atomically in one SQLite transaction with zero premature broadcasts", () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sqlite = new SqliteSwarmStore({ dbPath, seedRolesOnInit: true });

    try {
      sqlite.store.createBoard({ boardId: "atomic-1", goal: "Atomic budget rollback" });
      sqlite.store.hireMember({
        boardId: "atomic-1",
        name: "impl-1",
        roleId: "implementer",
        budget: {
          allowedProviders: ["anvil"],
          maxTokens: 100,
          onLimit: "pause",
        },
      });

      const observedEvents: string[] = [];
      const unsub = sqlite.store.subscribe((evt) => {
        observedEvents.push(evt.type);
      });

      // Allow swarm_posts INSERT to succeed inside the transaction, then abort on swarm_budget_latches INSERT
      const faultDb = new DatabaseSync(dbPath);
      faultDb.exec(`
        CREATE TRIGGER fail_latch_insert
        BEFORE INSERT ON swarm_budget_latches
        BEGIN
          SELECT RAISE(ABORT, 'simulated latch write failure');
        END;
      `);

      assert.throws(
        () =>
          sqlite.store.recordUsage({
            boardId: "atomic-1",
            memberName: "impl-1",
            deltaTokens: 100,
          }),
        (err: unknown) =>
          err instanceof SqliteSwarmStoreError && err.code === "DATABASE_ERROR",
      );

      // Zero premature listener notifications (no board.post, member.budget_limit, or member.updated)
      assert.deepEqual(observedEvents, []);

      // In-memory state must have neither the alert post nor partial member/latch mutations
      assert.equal(sqlite.store.getPosts("atomic-1").length, 0);
      const memInMem = sqlite.store.getMember("atomic-1", "impl-1");
      assert.equal(memInMem?.tokensUsed, 0);
      assert.equal(memInMem?.paused, false);
      assert.equal(sqlite.store.exportBoardAuxiliaryState("atomic-1")?.budgetAlertLatches.length, 0);

      // Verify on-disk SQLite state via a fresh reader has zero partial commit
      const postCount = (
        faultDb.prepare("SELECT COUNT(*) AS cnt FROM swarm_posts WHERE board_id = ?").get("atomic-1") as {
          cnt: number;
        }
      ).cnt;
      assert.equal(postCount, 0);
      const latchCount = (
        faultDb.prepare("SELECT COUNT(*) AS cnt FROM swarm_budget_latches WHERE board_id = ?").get("atomic-1") as {
          cnt: number;
        }
      ).cnt;
      assert.equal(latchCount, 0);

      // Clear fault and verify retry commits alert post + paused member + latch atomically
      faultDb.exec("DROP TRIGGER fail_latch_insert;");
      faultDb.close();

      const okUsage = sqlite.store.recordUsage({
        boardId: "atomic-1",
        memberName: "impl-1",
        deltaTokens: 100,
      });
      assert.equal(okUsage.limitReached, true);
      assert.equal(okUsage.alertPost?.seq, 1);
      assert.deepEqual(observedEvents, [
        "board.post",
        "member.budget_limit",
        "member.updated",
      ]);
      assert.equal(sqlite.store.getPosts("atomic-1").length, 1);
      assert.equal(sqlite.store.getMember("atomic-1", "impl-1")?.paused, true);
      assert.equal(
        sqlite.store.exportBoardAuxiliaryState("atomic-1")?.budgetAlertLatches.length,
        1,
      );
      unsub();
    } finally {
      sqlite.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces loopback-only TCP binds, socket path safety, live-socket rejection, and stale ECONNREFUSED recovery", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sqlite = new SqliteSwarmStore({ dbPath });

    try {
      // Non-loopback TCP binds rejected fail-closed
      for (const badHost of ["0.0.0.0", "::", "100.64.0.10", "bench.example.test"]) {
        assert.throws(
          () =>
            new SwarmHttpServer({
              store: sqlite.store,
              socketPath: null,
              tcpHost: badHost,
              tcpPort: 0,
            }),
          (err: unknown) =>
            err instanceof SwarmHttpServerError &&
            err.code === "NON_LOOPBACK_BIND",
        );
      }

      // Loopback 127.0.0.1 TCP bind works cleanly
      const tcpSrv = new SwarmHttpServer({
        store: sqlite.store,
        socketPath: null,
        tcpHost: "127.0.0.1",
        tcpPort: 0,
      });
      const addrs = await tcpSrv.start();
      try {
        assert.equal(addrs.tcpAddress?.host, "127.0.0.1");
        assert.ok((addrs.tcpAddress?.port ?? 0) > 0);
        const res = await sendTcpHttp(
          addrs.tcpAddress!.port,
          "GET",
          "/api/v1/swarms",
          { headers: defaultCallerHeaders() },
        );
        assert.equal(res.status, 200);
      } finally {
        await tcpSrv.close();
      }

      // Socket path > 104 bytes fails closed
      const longSock = join(tmp, `${"x".repeat(110)}.sock`);
      const longSrv = new SwarmHttpServer({
        store: sqlite.store,
        socketPath: longSock,
      });
      await assert.rejects(
        () => longSrv.start(),
        (err: unknown) =>
          err instanceof SwarmHttpServerError &&
          err.code === "UNSAFE_SOCKET_PATH",
      );

      // Symlinked socket path fails closed without unlinking target
      const target = join(tmp, "keep.txt");
      writeFileSync(target, "keep");
      const linkSock = join(tmp, "link.sock");
      symlinkSync(target, linkSock);
      const linkSrv = new SwarmHttpServer({
        store: sqlite.store,
        socketPath: linkSock,
      });
      await assert.rejects(
        () => linkSrv.start(),
        (err: unknown) =>
          err instanceof SwarmHttpServerError &&
          err.code === "UNSAFE_SOCKET_PATH",
      );
      assert.equal(existsSync(target), true);

      // Live socket cannot be stolen/unlinked
      const liveSock = join(tmp, "live.sock");
      const activeNet = createNetServer();
      await new Promise<void>((res) => activeNet.listen(liveSock, res));
      try {
        const conflictSrv = new SwarmHttpServer({
          store: sqlite.store,
          socketPath: liveSock,
        });
        await assert.rejects(
          () => conflictSrv.start(),
          (err: unknown) =>
            err instanceof SwarmHttpServerError &&
            err.code === "SOCKET_IN_USE",
        );
      } finally {
        await new Promise<void>((res) => activeNet.close(() => res()));
      }

      // Stale (ECONNREFUSED) socket file IS cleaned up and rebound safely
      const staleSock = join(tmp, "stale.sock");
      const staleNet = createNetServer();
      await new Promise<void>((res) => staleNet.listen(staleSock, res));
      // Close the underlying fd without letting node unlink? Node unlinks on close,
      // so simulate a leftover stale socket by binding in a short child killed with SIGKILL.
      await new Promise<void>((res) => staleNet.close(() => res()));

      await new Promise<void>((resolve, reject) => {
        const child = spawn(
          process.execPath,
          [
            "-e",
            `import("node:net").then(({createServer})=>{const s=createServer();s.listen(${JSON.stringify(staleSock)},()=>{process.stdout.write("READY");});});`,
          ],
          { stdio: ["ignore", "pipe", "pipe"] },
        );
        child.stdout.once("data", () => {
          child.kill("SIGKILL");
        });
        child.once("exit", () => resolve());
        child.once("error", reject);
      });
      assert.equal(lstatSync(staleSock).isSocket(), true);

      const reboundSrv = new SwarmHttpServer({
        store: sqlite.store,
        socketPath: staleSock,
      });
      await reboundSrv.start();
      try {
        const hz = await sendUnixHttp(staleSock, "GET", "/healthz");
        assert.equal(hz.status, 200);
      } finally {
        await reboundSrv.close();
      }
      assert.equal(existsSync(staleSock), false);
    } finally {
      sqlite.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("T803 — plugin.json manifest, pi-durable plugin registration, and CLI supervision", () => {
  it("ships valid plugin.json (id: anvil.swarm) and binds ChordKinds + pi-durable extension cleanly", async () => {
    const manifest = JSON.parse(
      readFileSync(join(THIS_DIR, "plugin.json"), "utf8"),
    );
    assert.equal(manifest.id, PLUGIN_ID);
    assert.equal(manifest.id, "anvil.swarm");
    assert.equal(manifest.entry, "./plugin.ts");
    assert.equal(manifest.server, "./http-server.ts");
    assert.deepEqual(manifest.provides.chordKinds, [
      "anvil.swarm.role",
      "anvil.swarm.board",
      "anvil.swarm.policy",
    ]);
    assert.equal(manifest.config.dbPath, "/sandbox/data/d/anvil-swarm/swarm.db");
    assert.equal(manifest.config.socketPath, "/.openshell/run/swarm.sock");

    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");

    const registeredKinds: string[] = [];
    const registeredExtensions: string[] = [];
    const mockHost = {
      ChordKinds: {
        register: (desc: { kind: string }) => {
          registeredKinds.push(desc.kind);
        },
      },
      piDurable: {
        registerExtension: (ext: { name: string }) => {
          registeredExtensions.push(ext.name);
        },
      },
    };

    const plugin = registerSwarmPlugin(mockHost, {
      dbPath,
      socketPath: sockPath,
    });
    assert.equal(plugin.id, "anvil.swarm");
    assert.deepEqual(registeredKinds, [
      "anvil.swarm.role",
      "anvil.swarm.board",
      "anvil.swarm.policy",
    ]);
    assert.deepEqual(registeredExtensions, ["anvil.swarm.worker"]);

    try {
      await plugin.start();
      const res = await sendUnixHttp(sockPath, "GET", "/api/v1/swarms", {
        headers: defaultCallerHeaders(),
      });
      assert.equal(res.status, 200);
      assert.deepEqual(JSON.parse(res.body).swarms, []);
    } finally {
      await plugin.stop();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports standalone CLI startup, --healthcheck probe, and graceful SIGTERM teardown", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const sockPath = join(tmp, "swarm.sock");
    const pluginEntry = join(THIS_DIR, "plugin.ts");

    const daemon = spawn(
      process.execPath,
      [pluginEntry, "--db", dbPath, "--socket", sockPath],
      { stdio: ["ignore", "pipe", "pipe"] },
    );

    let stderrBuf = "";
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`Daemon startup timeout; stderr=${stderrBuf}`)),
          5000,
        );
        daemon.stderr.on("data", (chunk: Buffer) => {
          stderrBuf += chunk.toString("utf8");
          if (stderrBuf.includes("listening on")) {
            clearTimeout(timer);
            resolve();
          }
        });
        daemon.once("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`Daemon exited early (${code}); stderr=${stderrBuf}`));
        });
      });

      // Run CLI --healthcheck against the live Unix socket
      const hcExit = await new Promise<number>((resolve, reject) => {
        const hc = spawn(
          process.execPath,
          [pluginEntry, "--healthcheck", "--socket", sockPath],
          { stdio: "ignore" },
        );
        hc.once("exit", (code) => resolve(code ?? 1));
        hc.once("error", reject);
      });
      assert.equal(hcExit, 0);

      // Graceful SIGTERM shuts down cleanly and unlinks socket
      const termExit = await new Promise<number>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("Daemon did not exit on SIGTERM")),
          5000,
        );
        daemon.once("exit", (code) => {
          clearTimeout(timer);
          resolve(code ?? 1);
        });
        daemon.kill("SIGTERM");
      });
      assert.equal(termExit, 0);
      assert.equal(existsSync(sockPath), false);
    } finally {
      if (daemon.exitCode === null) {
        daemon.kill("SIGKILL");
      }
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("tightens pre-existing 0644 swarm.db permissions back to 0600 on reopen", () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    try {
      const initial = new SqliteSwarmStore({ dbPath });
      initial.close();

      chmodSync(dbPath, 0o644);
      assert.equal(statSync(dbPath).mode & 0o777, 0o644);

      const reopened = new SqliteSwarmStore({ dbPath });
      try {
        assert.equal(statSync(dbPath).mode & 0o777, 0o600);
      } finally {
        reopened.close();
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("resolves ANVIL_SWARM_SOCKET=none, ANVIL_SWARM_PORT, and empty ANVIL_SWARM_HOST consistently in --healthcheck", async () => {
    const tmp = makeTempDir();
    const dbPath = join(tmp, "db", "swarm.db");
    const pluginEntry = join(THIS_DIR, "plugin.ts");

    // Pick a free ephemeral loopback port
    const freePort = await new Promise<number>((resolve, reject) => {
      const probe = createNetServer();
      probe.once("error", reject);
      probe.listen(0, "127.0.0.1", () => {
        const addr = probe.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        probe.close(() => resolve(port));
      });
    });

    const env = {
      ...process.env,
      ANVIL_SWARM_DB_PATH: dbPath,
      ANVIL_SWARM_SOCKET: "none",
      ANVIL_SWARM_HOST: "",
      ANVIL_SWARM_PORT: String(freePort),
    };

    const daemon = spawn(process.execPath, [pluginEntry], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stderrBuf = "";
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error(`TCP daemon startup timeout; stderr=${stderrBuf}`)),
          5000,
        );
        daemon.stderr.on("data", (chunk: Buffer) => {
          stderrBuf += chunk.toString("utf8");
          if (stderrBuf.includes("listening on")) {
            clearTimeout(timer);
            resolve();
          }
        });
        daemon.once("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`TCP daemon exited early (${code}); stderr=${stderrBuf}`));
        });
      });

      // Healthcheck with ANVIL_SWARM_SOCKET=none + ANVIL_SWARM_HOST="" + ANVIL_SWARM_PORT
      const hc1 = await new Promise<number>((resolve, reject) => {
        const hc = spawn(process.execPath, [pluginEntry, "--healthcheck"], {
          env,
          stdio: "ignore",
        });
        hc.once("exit", (code) => resolve(code ?? 1));
        hc.once("error", reject);
      });
      assert.equal(hc1, 0);

      // Healthcheck with ANVIL_SWARM_PORT alone (ANVIL_SWARM_SOCKET unset -> TCP-only parity)
      const envPortOnly: NodeJS.ProcessEnv = { ...env };
      delete envPortOnly.ANVIL_SWARM_SOCKET;
      const hc2 = await new Promise<number>((resolve, reject) => {
        const hc = spawn(process.execPath, [pluginEntry, "--healthcheck"], {
          env: envPortOnly,
          stdio: "ignore",
        });
        hc.once("exit", (code) => resolve(code ?? 1));
        hc.once("error", reject);
      });
      assert.equal(hc2, 0);

      const termExit = await new Promise<number>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("TCP daemon did not exit on SIGTERM")),
          5000,
        );
        daemon.once("exit", (code) => {
          clearTimeout(timer);
          resolve(code ?? 1);
        });
        daemon.kill("SIGTERM");
      });
      assert.equal(termExit, 0);
    } finally {
      if (daemon.exitCode === null) {
        daemon.kill("SIGKILL");
      }
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

it("offers options only to the owner and sends one explicit answer to the coordinator", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "questions.sock");
  const rows = [{ number: 1, multiple: true, choices: [
    "Print the full monthly report including latency trends and service quality measurements", "Mail",
  ], recommended: 2, reason: "Faster" }];
  const replies = [JSON.stringify(rows), "invalid JSON", "Thanks."];
  const plugin = createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "chat.db"), startStallMonitor: false,
    projects: { root: dir, binary: "/unused", models: ["anvil/llm.primary"] },
    chatFetch: async () => Response.json({ choices: [{ message: { content: replies.shift() } }], usage: { total_tokens: 20 } }),
  });
  try {
    await plugin.start();
    const question = "Which formats?";
    const {seq:source} = plugin.store.postMessage({
      from: "coordinator", boardId: "general", body: "1. " + question, kind: "message", requestId: "chat:1:coordinator:direct",
    });
    const post = (action: string, answers?: string[], owner = true) =>
      sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/project", {
        headers: defaultCallerHeaders({ "Content-Type": "application/json", "X-Anvil-Bench-Owner": String(owner) }),
        body: JSON.stringify({action, source, answers}),
      });
    assert.equal((await post("question-options", undefined, false)).status, 403);
    assert.deepEqual(JSON.parse((await post("question-options")).body), [
      { question, multiple: true, choices: rows[0].choices, recommended: 2, reason: "Faster" },
    ]);
    assert.deepEqual(JSON.parse((await post("question-options")).body), [{question, multiple:false, choices:[]}]);
    assert.equal((await post("reply-questions", [])).status, 409);
    assert.equal((await post("reply-questions", ["Mail"], false)).status, 403);
    assert.equal(plugin.store.getPosts("general").filter(p => p.kind === "message").at(-1)?.seq, source);
    const stream = await openUnixSse(socketPath, "/api/v1/swarms/general/board/events", defaultCallerHeaders());
    try {
      const answers = ["Print, Mail @all [file:1234]"];
      const sent = JSON.parse((await post("reply-questions", answers)).body);
      assert.deepEqual(sent.mentions, ["coordinator"]);
      assert.match(sent.body, /Which formats\? — Print, Mail/);
      assert.doesNotMatch(sent.body, /\[file:/);
      await stream.waitFor(text => text.includes("Print, Mail") && text.includes("Thanks."));
      assert.equal(JSON.parse((await post("reply-questions", answers)).body).seq, sent.seq);
    } finally {
      stream.close();
    }
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("separates specialist source denials from restrictions on editing", () => {
  const ask = "Delegate a repository review to the PRD Lead. Have the Lead request a dynamic API specialist. ";
  for (const restriction of ["Brief only.", "Do not inspect source.", "The specialist shouldn’t inspect files.",
    "Don't give the specialist\nsource access.", "The reviewer must work without source access.",
    "The specialist won't read code.", "It doesn't need to see files.", "Never edit or read the repository."])
    assert.equal(requestedReview(ask + restriction), "dynamic", restriction);
  for (const limit of ["Do not edit the source files before reading index.js.", "Do not modify any files.",
    "No edits. Inspect the source.", "Do not approve or start implementation."])
    assert.equal(requestedReview(ask + limit), "dynamic-source", limit);
});

it("requires fresh Lead and dynamic reports even after an identical completed review", async () => {
  const root = makeTempDir();
  const socketPath = join(root, "review.sock");
  const source = join(root, "source");
  mkdirSync(source);
  git(source, "init", "-q", "-b", "main");
  writeFileSync(join(source, "index.js"), "export const answer = 42;");
  for (const name of ["a.js", "b.js", "c.js"]) writeFileSync(join(source, name), "// related");
  writeFileSync(join(source, "other.js"), "export const outsideScope = true;");
  git(source, "add", ".");
  git(source, "commit", "-qm", "Fixture");
  const request = "@coordinator Delegate a fresh review of this repo to the PRD Lead. Have the Lead request a dynamic API specialist. " +
    "Read index.js first. Do not edit the source files." + "\nAdditional requirements.".repeat(60);
  const summaries: string[] = [];
  const delayed = Promise.withResolvers<void>();
  let round = 1;
  let attempts = 0;
  let invalidAttempts = 0;
  let specialistTurns = 0;
  let echoed = false;
  let truncated = false;
  const plugin = createAnvilSwarmPlugin({
    socketPath, dbPath: join(root, "chat.db"), startStallMonitor: false,
    projects: { root, binary: "/unused", models: ["anvil/llm.primary"], repositories: { general: source } },
    chatFetch: async (_, init) => {
      const { messages, max_tokens } = JSON.parse(String(init?.body));
      const system = messages[0].content;
      const input = messages.at(-1).content;
      const reply = (content: string) => Response.json({ choices: [{ message: { content } }], usage: { total_tokens: 10 } });
      if (system.includes("Select up to six")) {
        if (system.includes("You are @api-expert,")) {
          assert.doesNotMatch(input, /other.js/);
          assert.match(input, /index.js/);
          return reply('[{"path":"index.js"}]');
        }
        assert.match(input, /Read index.js first/);
        if (round === 2) return Response.json({ choices: [{ finish_reason:"length" }], usage:{ total_tokens:10 } });
        return reply('[{"path":"index.js"}]');
      }
      if (system.startsWith("You are @lead")) {
        assert.ok(input.includes(request) && input.includes("answer = 42"));
        if (round === 2) assert.doesNotMatch(JSON.stringify(messages), /Fresh (lead|specialist) 1|Combined plan 1/);
        if (input.includes("Consultation reports:")) {
          assert.ok(input.includes("Fresh specialist " + round));
          if (!echoed) {
            echoed = true;
            return reply(request);
          }
          if (round === 2 && !truncated) {
            truncated = true;
            return Response.json({ choices: [{ finish_reason: "length" }], usage: { total_tokens: 10 } });
          }
          if (round === 2) assert.equal(max_tokens, 16384);
          return reply("Fresh lead " + round);
        }
        if (round === 3) {
          if (++invalidAttempts === 2) return Response.json({ choices: [{ finish_reason:"length" }], usage:{ total_tokens:10 } });
          return reply("REQUEST + | missing specialty");
        }
        if (round === 2 && ++attempts === 1) return reply("Both previous reports are in.");
        return reply("REQUEST +API Expert | Check the interface");
      }
      if (system.startsWith("You are @coordinator")) {
        if (round === 1 && !system.includes("Your previous answer was cut off")) {
          assert.equal(max_tokens, 16384);
          assert.match(input, /Fresh lead 1/);
          assert.match(input, /Fresh specialist 1/);
          return Response.json({ choices: [{ finish_reason: "length" }], usage: { total_tokens: 10 } });
        }
        assert.equal(max_tokens, round === 2 ? 8192 : 24576);
        summaries.push(input);
        return reply("Combined plan " + round);
      }
      assert.equal(messages.length, 2);
      if (round === 4) {
        assert.match(input, /answer = 42/);
        await setAccess("brief");
        return reply("Report after revocation");
      }
      if (round === 1) {
        assert.match(input, /answer = 42/);
        assert.doesNotMatch(input, /outsideScope|Additional requirements/);
        if (++specialistTurns === 1) return reply('READ [{"path":"other.js","line":1}]');
        assert.match(input, /unavailable/);
      } else {
        // The identical role is reused for a request with an explicit restriction.
        assert.doesNotMatch(input, /Git evidence|answer = 42|outsideScope/);
        await delayed.promise;
      }
      return reply("Fresh specialist " + round);
    },
  });
  const headers = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true", "Content-Type":"application/json" });
  const path = "/api/v1/swarms/general/board/";
  const send = (suffix = "") => sendUnixHttp(socketPath, "POST", path + "posts", {
    headers, body: JSON.stringify({ body: request + suffix, request_id: "review-" + round }),
  });
  const setAccess = async (specialistAccess: string) => {
    const settings = await sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/project", {
      headers, body: JSON.stringify({ action: "settings", workerModel: "anvil/llm.primary", parallelism: 2,
        contextTokens: 65536, lifetimeMinutes: 60, specialistAccess }),
    });
    assert.equal(settings.status, 200);
  };
  try {
    await plugin.start();
    plugin.store.hireMember({ boardId:"general", name:"lead", roleId:"prd-lead" });
    const stream = await openUnixSse(socketPath, path + "events", headers);
    try {
      await send();
      await stream.waitFor(s => s.includes("Combined plan 1"));
      assert.match(summaries[0], /Fresh lead 1/);
      assert.match(summaries[0], /Partial source review [a-f0-9]{8} · index.js:1-1/);
      assert.equal(specialistTurns, 2);
      round++;
      await send("\nDo not give the specialist repository access.");
      await stream.waitFor(s => s.split(":coordinator:help").length >= 3);
      assert.equal(summaries.length, 1);
      delayed.resolve();
      await stream.waitFor(s => s.includes("Combined plan 2"));
      assert.equal(attempts, 2);
      assert.equal(plugin.store.getPosts("general").filter(p => p.requestId?.endsWith(":coordinator:help")).length, 2);
      assert.match(summaries[1], /Fresh specialist 2/);
      assert.match(summaries[1], /Brief only · No source inspected/);
      assert.equal(plugin.store.listMembers("general").filter(m => m.conversation?.startsWith("project:consult:")).length, 1);
      assert.match(summaries[1], /Fresh lead 2/);
      assert.doesNotMatch(summaries[1], /Fresh (lead|specialist) 1/);
      round++;
      await send();
      await stream.waitFor(s => s.includes("No plan was issued"));
      assert.equal(invalidAttempts, 3);
      round++;
      await setAccess("review");
      await send();
      await stream.waitFor(s => s.includes("Specialist access changed"));
      assert.ok(!plugin.store.getPosts("general").some(p => p.body.includes("Report after revocation")));
      assert.equal(summaries.length, 2);
      assert.ok(plugin.store.getPosts("general").every(p => !p.body.includes("Both previous reports")));
    } finally { stream.close(); }
  } finally {
    delayed.resolve();
    await plugin.stop();
    rmSync(root, { recursive:true, force:true });
  }
});

it("grounds the owner's planning thread in one committed snapshot and refuses stale drafts", async () => {
  const dir = makeTempDir();
  const source = join(dir, "source");
  mkdirSync(source);
  git(source, "init", "-q", "-b", "main");
  writeFileSync(join(source, "holds.js"), "export const minutes = 37;\n" + "\n".repeat(510) + "export const verified = true;\n");
  writeFileSync(join(source, "credentials.js"), "omitted\n");
  writeFileSync(join(source, ".hidden.js"), "omitted\n");
  symlinkSync("credentials.js", join(source, "alias.js"));
  git(source, "add", ".");
  git(source, "commit", "-qm", "Test");
  writeFileSync(join(source, "holds.js"), "not committed\n");
  writeFileSync(join(source, "local.js"), "untracked\n");
  const owner = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
  const socketPath = join(dir, "review.sock");
  const prompts: string[] = [];
  const draftLimits: number[] = [];
  const limits: number[] = [];
  const replies = ["No repository attached.", '[{"path":"alias.js"},{"path":"holds.js"}]',
    "partial @lead", "@lead check the deadline", 'READ [{"path":"holds.js","find":"const verified"}]',
    "The default is 37.", "partial", "1. Is the deadline verified?\n2. Which duration?\n3. Where is the rollout record?", "Use the new duration. Any exceptions?"];
  const plugin = createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "chat.db"), startStallMonitor: false,
    projects: { root: dir, binary: "/unused", models: ["anvil/llm.primary"], repositories: { general: source } },
    chatFetch: async (_, init) => {
      const { messages, max_tokens } = JSON.parse(String(init?.body));
      if (messages[0].content.startsWith("Verify proposed owner questions")) {
        const { sources, questions } = JSON.parse(messages[1].content);
        assert.deepEqual(questions, ["Is the deadline verified?", "Which duration?", "Where is the rollout record?"]);
        const source = sources.findIndex((s: string) => s.includes("verified = true"));
        assert.ok(source >= 0);
        assert.doesNotMatch(messages[1].content, /omitted|not committed|untracked/);
        const content = JSON.stringify([{number:1, kind:"verified", source:source+1, note:"Verification is enabled."},
          {number:2, kind:"decision"}, {number:3, kind:"unknown", note:"Rollout record unavailable."}]);
        return Response.json({choices:[{message:{content}}],usage:{total_tokens:20}});
      }
      prompts.push(messages.at(-1).content);
      limits.push(max_tokens);
      if (messages[0].content.includes("compact PRD JSON")) draftLimits.push(max_tokens);
      const content = replies.shift();
      const finish_reason = content?.startsWith("partial") ? "length" : "stop";
      return Response.json({ choices: [{ finish_reason, message: { content } }], usage: { total_tokens: 20 } });
    },
  });
  const path = "/api/v1/swarms/general/";
  const post = (route: string, body: object, headers = owner) =>
    sendUnixHttp(socketPath, "POST", path + route, {
      headers: { ...headers, "Content-Type":"application/json" }, body: JSON.stringify(body),
    });
  try {
    await plugin.start();
    assert.equal((await post("members", {action:"hire", name:"lead", roleId:"prd-lead"})).status, 201);
    const stream = await openUnixSse(socketPath, path + "board/events", owner);
    try {
      const request = { body:"@coordinator review the active repo" };
      assert.equal((await post("board/posts", { ...request, request_id:"guest" }, defaultCallerHeaders())).status, 201);
      await stream.waitFor(s => s.includes("No repository attached."));
      assert.doesNotMatch(prompts[0], /holds\.js/);
      await post("board/posts", { ...request, request_id:"owner" });
      await stream.waitFor(s => s.includes("Which duration?"));
      const checked = plugin.store.getPosts("general").at(-1)!.body;
      assert.doesNotMatch(checked, /Is the deadline verified|Where is the rollout/);
      assert.match(checked, /Verification is enabled.*holds.js/);
      assert.match(checked, /Unverified.*Rollout record unavailable/);
      assert.match(checked, /1\. Which duration\?/);
      const guest = defaultCallerHeaders({ "X-Anvil-Caller-Username": "bob", "X-Anvil-Caller-Sub": BOB_SUB });
      assert.equal((await post("board/posts", { body:"@alice I agree?", request_id:"constructor" }, guest)).status, 201);
      await post("board/posts", { body:"@lead 45 minutes", request_id:"answer" });
      await stream.waitFor(s => s.includes("Use the new duration."));
      assert.deepEqual(limits.slice(2), [8192, 16384, 8192, 8192, 8192, 16384, 8192]);
      assert.equal(prompts[2], prompts[3]);
      assert.equal(prompts[6], prompts[7]);
      const posts = plugin.store.getPosts("general", { sinceSeq: 0, limit: 30 });
      assert.equal(posts.filter(p => p.requestId?.endsWith(":assignment:repo")).length, 1);
      assert.ok(posts.every(p => !p.body.includes("partial")));
      assert.doesNotMatch(prompts[4], /512 export const verified/);
      for (const text of prompts.slice(5)) assert.match(text, /512 export const verified/);
      assert.match(prompts[1], /Available files:\nholds.js$/);
      for (const text of prompts.slice(2)) {
        assert.match(text, /1 export const minutes = 37;/);
        assert.doesNotMatch(text, /omitted|not committed|untracked/);
      }
      const reply = plugin.store.getPosts("general", { sinceSeq: 0, limit: 30 }).at(-1)!;
      assert.match(reply.body, /holds\.js:509-512/);
      const projectView = async () =>
        JSON.parse((await sendUnixHttp(socketPath, "GET", path + "project", {headers:owner})).body);
      for (const first of ["partial", "", "{}"]) {
        replies.push(first, "{}");
        await post("project", { action:"draft", source:reply.seq });
        let state = await projectView();
        for (let i = 0; state.drafting && i < 100; i++) {
          await new Promise(resolve => setTimeout(resolve, 10));
          state = await projectView();
        }
        assert.match(state.error, /waves/);
        assert.deepEqual(state.projects, []);
        assert.equal(prompts.at(-1), prompts.at(-2));
      }
      assert.deepEqual(draftLimits, Array(6).fill(16384));
      git(source, "commit", "--allow-empty", "-qm", "Moved");
      await post("board/posts", { body:"@lead No exceptions", request_id:"stale" });
      await stream.waitFor(s => s.includes("active repository changed"));
      await post("project", { action:"draft", source:reply.seq });
      const state = await projectView();
      assert.match(state.error, /active repository changed/);
      assert.equal(state.reviews, undefined);
      assert.equal(prompts.length, 15);
      assert.match(prompts.at(-1)!, /512 export const verified/);
      replies.push('[{"path":"holds.js"}]', "partial @lead", "partial @lead");
      await post("board/posts", { ...request, request_id:"exhausted" });
      await stream.waitFor(s => s.includes("No assignment was sent"));
      assert.deepEqual(limits.slice(15), [1536, 8192, 16384]);
      assert.equal(plugin.store.getPosts("general", {sinceSeq:0, limit:30})
        .filter(p => p.requestId?.endsWith(":assignment:repo")).length, 1);
    } finally {
      stream.close();
    }
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("persists channel limits and routes coordinator handoffs through local models and SSE", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "chat.sock");
  const calls: Array<{ model: string; reasoning_effort?: string; messages: Array<{ content: string }> }> = [];
  const folder = join(dir, ".bench-tools", "skills", "writing");
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, "SKILL.md"), "Explain with concrete examples.".repeat(500));
  const other = join(dir, ".bench-tools", "skills", "editing");
  mkdirSync(other);
  writeFileSync(join(other, "SKILL.md"), "Check spelling.");
  const replies = ["@lead outline the project", "Start with a draft.", "Draft first.", "Still here."];
  const open = () => createAnvilSwarmPlugin({
    dbPath: join(dir, "chat.db"), socketPath, startStallMonitor: false,
    projects: { root: dir, binary: "/unused", models: ["anvil/llm.primary", "anvil/llm.secondary"] },
    chatFetch: async (url, init) => {
      assert.equal(url, "http://127.0.0.1:8000/v1/chat/completions");
      calls.push(JSON.parse(String(init?.body)));
      return Response.json({
        choices: [{ message: { content: replies.shift() } }],
        usage: { total_tokens: 50 },
      });
    },
  });
  let plugin = open();
  const post = (route: string, payload: unknown) =>
    sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/" + route, {
      headers: { ...defaultCallerHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  try {
    await plugin.start();
    const budget = { instructions:"Prefer bullets.", trigger:"Plan new releases", thinking: "high", contextTokens: 131072, maxTokens: 4096, memoryMessages: 0, lifetimeMinutes: 30, workTools: ["skill:writing"] };
    const hire = { action: "hire", name: "lead", roleId: "prd-lead", model: "anvil/llm.secondary", budget };
    assert.equal((await post("members", {...hire, conversation:"project:consult:lead"})).status, 400);
    for (const invalid of [{thinking:"invalid"}, {instructions:"絵".repeat(700)}, {trigger:"ping @all"}, {routing:"changed"}])
      assert.equal((await post("members", { ...hire, budget: invalid })).status, 400);
    assert.equal((await post("members", { ...hire, budget: { memoryMessages: -1 } })).status, 400);
    assert.equal((await post("members", { ...hire, budget: { workTools: ["skill:absent"] } })).status, 409);
    assert.equal((await post("members", { ...hire, budget: {
      workTools:["skill:editing","skill:writing"], contextTokens:1024,
    }})).status, 409);
    assert.equal((await post("members", hire)).status, 201);
    const stream = await openUnixSse(socketPath, "/api/v1/swarms/general/board/events", defaultCallerHeaders());
    try {
      const message = { body: "Plan our release", request_id: "first" };
      assert.equal((await post("board/posts", message)).status, 201);
      await stream.waitFor((s) => s.includes("Draft first."));
      assert.equal((await post("board/posts", message)).status, 200);
      assert.deepEqual(calls.map((c) => c.model), ["llm.primary", "llm.secondary", "llm.primary"]);
      assert.match(calls[0].messages[0].content, /#2 @lead .*Plan new releases/);
      assert.doesNotMatch(calls[0].messages[0].content, /Prefer bullets/);
      assert.match(calls[1].messages[0].content, /Prefer bullets/);
      assert.deepEqual(calls.map(c => c.reasoning_effort), [undefined, "high", undefined]);
      assert.equal(calls[1].messages.length, 2);
      const user = calls[1].messages[1].content;
      assert.match(user, /Explain with concrete examples/);
      assert.ok(Buffer.byteLength(user.slice(user.indexOf("\n\nTool reference"))) <= budget.maxTokens / 5);
      assert.doesNotMatch(JSON.stringify(calls[0]), /Explain with concrete examples/);
      assert.match(calls[2].messages.at(-1)!.content, /lead: @coordinator Start with a draft/);
    } finally {
      stream.close();
    }
    await plugin.stop();
    plugin = open();
    await plugin.start();
    const lead = plugin.store.getMember("general", "lead")!;
    assert.deepEqual(lead.budget, { ...lead.budget, ...budget });
    assert.equal(lead.tokensUsed, 50);
    assert.equal((await post("members", {action:"update_budget", name:"lead", budget:{workTools:[]}})).status,200);
    assert.deepEqual(plugin.store.getMember("general", "lead")!.budget.workTools, []);
    assert.equal((await post("members", {action:"update_budget", name:"lead", budget:{contextTokens:1048576}})).status,200);
    assert.equal(plugin.store.getMember("general", "lead")!.budget.contextTokens,1048576);
    assert.equal(plugin.store.getPosts("general").length, 4);
    plugin.store.pauseMember({boardId:"general",memberName:"lead"});
    await post("board/posts", { body: "@coordinator remind me", request_id: "second" });
    assert.ok(calls[3].messages.some((m) => m.content.includes("Plan our release")));
    assert.doesNotMatch(calls[3].messages[0].content, /@lead/);
    plugin.store.resumeMember({boardId:"general",memberName:"lead"});
    plugin.store.hireMember({ boardId: "general", name: "expired", roleId: "monitor", joinedAt: 1, budget: { lifetimeMinutes: 1 } });
    await post("board/posts", { body: "@expired test", request_id: "third" });
    assert.equal(calls.length, 4);
    replies.push("Here is the draft.");
    await post("board/posts", { body: "@lead draft our PRD", request_id: "interview" });
    await new Promise(resolve => setImmediate(resolve));
    assert.match(plugin.store.getPosts("general").at(-1)!.body, /ready to review the remaining PRD questions[?]/);
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const scenario of ["complete", "short report", "retry", "retry exhausted", "budget exhausted"]) {
  it("waits for every delegated report and publishes at most one plan: " + scenario, async () => {
    const dir = makeTempDir();
    const delayed = Promise.withResolvers<void>();
    const calls: string[] = [];
    const summaries: string[] = [];
    const limits: number[] = [];
    let echoed = false;
    const plugin = createAnvilSwarmPlugin({
      dbPath: join(dir, "chat.db"), socketPath: join(dir, "chat.sock"), startStallMonitor: false,
      chatFetch: async (_, init) => {
        const { messages, max_tokens } = JSON.parse(String(init?.body));
        const name = messages[0].content.match(/^You are @(\w+)/)[1];
        const reply = (content: string, finish_reason = "stop", usage = 30) => Response.json({
          choices: [{ message: { content }, finish_reason }], usage: { total_tokens: usage },
        });
        if (name === "motion" && !echoed) {
          echoed = true;
          return reply("@motion storyboard, @lead write the PRD");
        }
        calls.push(name);
        if (name === "motion") {
          assert.match(messages.at(-1).content, /previous reply copied/);
          await delayed.promise;
          return reply("Storyboard with a dolly shot", scenario === "short report" ? "length" : "stop");
        }
        if (name === "lead") return reply("@coordinator PRD for @motion");
        if (calls.length === 1) return reply("@motion storyboard, @lead write the PRD");
        summaries.push(messages.at(-1).content);
        limits.push(max_tokens);
        if (scenario === "budget exhausted") return reply("partial", "length", 10000000);
        if (scenario === "retry exhausted" || (scenario === "retry" && summaries.length === 1))
          return reply("partial @motion", "length");
        return reply("Combined plan from @lead and @motion");
      },
    });
    const flush = () => new Promise<void>((resolve) => setImmediate(resolve));
    try {
      await plugin.start();
      const boardId = "general";
      const { store } = plugin;
      store.hireMember({ boardId, name: "lead", roleId: "prd-lead" });
      store.hireMember({ boardId, name: "motion", roleId: "specialist" });
      store.postMessage({ boardId, from: "alice", body: "@coordinator Plan a commercial with @lead and @motion" });
      await flush();
      assert.deepEqual(calls, ["coordinator", "lead", "motion"]);
      assert.deepEqual(store.getPosts(boardId).map((p) => p.from), ["alice", "coordinator", "lead"]);
      delayed.resolve();
      await flush();
      const posts = store.getPosts(boardId);
      assert.ok(posts.every(p => !p.body.includes("partial")));
      if (scenario === "short report") {
        assert.equal(calls.length, 3);
        assert.equal(posts.at(-1)?.kind, "system");
        assert.match(posts.at(-1)!.body, /token limit/);
      } else {
        const retried = scenario.startsWith("retry");
        assert.deepEqual(limits, retried ? [8192,16384] : [8192]);
        assert.deepEqual(calls, ["coordinator", "lead", "motion", "coordinator", ...(retried ? ["coordinator"] : [])]);
        if (retried) {
          assert.equal(summaries[1], summaries[0]);
          assert.equal(store.getMember(boardId, "coordinator")!.tokensUsed, 90);
        }
        if (scenario.endsWith("exhausted")) {
          assert.equal(posts.at(-1)?.kind, "system");
          assert.match(posts.at(-1)!.body, retried ? /twice/ : /token limit/);
        } else {
          assert.deepEqual(posts.map((p) => p.from), ["alice", "coordinator", "lead", "motion", "coordinator"]);
          assert.equal(posts.at(-1)!.requestId, "chat:4:coordinator:answer");
        }
        assert.match(summaries[0], /Plan a commercial/);
        assert.match(summaries[0], /PRD for @motion/);
        assert.match(summaries[0], /Storyboard with a dolly shot/);
      }
    } finally {
      delayed.resolve();
      await plugin.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

it("persists a bench owner's opt-out without uncapping guests or resetting usage", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "room.sock");
  const owner = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
  const guest = defaultCallerHeaders({ "X-Anvil-Caller-Username": "bob", "X-Anvil-Caller-Sub": BOB_SUB });
  const open = () => createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "room.db"), startStallMonitor: false,
    chatFetch: async () => Response.json({
      choices: [{ message: { content: "Still working." } }], usage: { total_tokens: 30 },
    }),
  });
  let plugin = open();
  const post = (headers: typeof owner, body: unknown, route = "members") =>
    sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/" + route, {
      headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  const toggle = { action: "set_owner_budgets", enabled: false };
  const target = { boardId: "general", memberName: "coordinator" };
  try {
    await plugin.start();
    for (const caller of [owner, guest]) assert.equal((await post(caller, { action: "join" })).status, 200);
    const coordinator = plugin.store.getRole("coordinator")!;
    for (const caller of [owner, guest])
      assert.equal((await post(caller, {...coordinator, instructions:"Replace routing"}, "roles")).status, 403);
    assert.deepEqual(plugin.store.getRole("coordinator"), coordinator);
    plugin.store.putRole({...coordinator,roleId:"oversized", instructions:"é".repeat(1025)});
    assert.equal((await post(owner, { action:"hire", name:"extra", roleId:"oversized" })).status, 400);
    assert.equal((await post(guest, toggle)).status, 403);
    assert.equal((await sendUnixHttp(socketPath, "PATCH", "/api/v1/swarms/general/policy", {
      headers: guest, body: JSON.stringify({ ownerTokenBudgetsEnabled: false }),
    })).status, 403);
    assert.equal((await post(owner, { ...toggle, enabled: "false" })).status, 400);
    assert.equal(plugin.store.getPolicy().ownerTokenBudgetsEnabled, true);
    plugin.store.updateMemberBudget({ ...target, budget: { maxTokens: 1 } });
    plugin.store.recordUsage({ ...target, deltaTokens: 2 });
    const stream = await openUnixSse(socketPath, "/api/v1/swarms/general/board/events", owner);
    try {
      const response = await post(owner, toggle);
      assert.equal(response.status, 200);
      assert.equal(JSON.parse(response.body).policy.ownerTokenBudgetsEnabled, false);
      await stream.waitFor(data => data.includes('"ownerTokenBudgetsEnabled":false'));
      assert.equal(plugin.store.getMember("general", "coordinator")?.paused, true);
      assert.equal((await post(owner, { action: "resume", name: "coordinator" })).status, 200);
      await post(owner, { body: "@coordinator status", request_id: "uncapped" }, "board/posts");
      await stream.waitFor(data => data.includes("Still working."));
    } finally {
      stream.close();
    }
    await plugin.stop();
    plugin = open();
    await plugin.start();
    assert.equal(plugin.store.getPolicy().ownerTokenBudgetsEnabled, false);
    const member = plugin.store.getMember("general", "coordinator")!;
    assert.equal(member.tokensUsed, 32);
    assert.equal(member.budget.maxTokens, 1);
    assert.equal(member.paused, false);
    const visitor = { ...target, memberName: "coord-bob" };
    plugin.store.updateMemberBudget({ ...visitor, budget: { maxTokens: 1 } });
    plugin.store.recordUsage({ ...visitor, deltaTokens: 2 });
    assert.equal(plugin.store.getMember("general", "coord-bob")?.paused, true);
    assert.equal((await post(owner, { ...toggle, enabled: true })).status, 200);
    plugin.store.recordUsage({ ...target, deltaTokens: 1 });
    assert.equal(plugin.store.getMember("general", "coordinator")?.paused, true);
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("limits unsolicited turns to one eligible bot and rechecks the channel limit before publication", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "participation.sock");
  const owner = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
  const guest = defaultCallerHeaders({ "X-Anvil-Caller-Username": "bob", "X-Anvil-Caller-Sub": BOB_SUB });
  const prompts: string[] = [];
  const started = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const open = () => createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "room.db"), startStallMonitor: false,
    chatFetch: async (_, init) => {
      const { messages } = JSON.parse(String(init!.body));
      prompts.push(messages[0].content);
      const index = prompts.length;
      if (index === 1) {
        started.resolve();
        await resume.promise;
      }
      return Response.json({ choices: [{ message: { content: "Finding " + index } }], usage: { total_tokens: 12 } });
    },
  });
  let plugin = open();
  const post = (headers: typeof guest, body: unknown, route = "members") =>
    sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/" + route, {
      headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  const patch = async (caller: typeof guest, name: string, budget: unknown, status = 200) =>
    assert.equal((await post(caller, { action:"update_budget", name, budget })).status, status);
  let id = 0;
  const send = async (body: string) =>
    assert.equal((await post(owner, { body, request_id: "message-" + ++id }, "board/posts")).status, 201);
  try {
    await plugin.start();
    const hire = { action:"hire", name:"scout", roleId:"specialist", specialty:"Researcher" };
    const raise = {guestParticipationLimit:"collaborative"};
    assert.equal((await post(guest, {...hire, budget:raise})).status, 403);
    assert.equal((await post(guest, {...hire, budget:{responseLength:"brief", askFollowUps:false}})).status, 201);
    await patch(guest, "scout", raise, 403);
    await patch(guest, "coordinator", raise, 403);
    await patch(owner, "coordinator", {cooldownSeconds: -1}, 400);
    await patch(guest, "scout", {participation: "always"}, 400);
    await patch(owner, "coordinator", {participation:"direct"});
    const link = "Evidence from https://example.test/study";
    await send(link);
    await patch(owner, "coordinator", {guestParticipationLimit:"reserved"});
    await send(link);
    assert.equal(prompts.length, 0);
    await patch(owner, "coordinator", raise);
    const stream = await openUnixSse(socketPath, "/api/v1/swarms/general/board/events", owner);
    try {
      await send(link);
      await started.promise;
      assert.match(prompts[0], /@scout.*Researcher/);
      assert.match(prompts[0], /Volunteer useful evidence/);
      assert.match(prompts[0], /one or two short sentences/);
      assert.match(prompts[0], /Skip optional questions/);
      await patch(owner, "coordinator", {guestParticipationLimit:"direct"});
      resume.resolve();
      await send("@scout review this finding");
      await stream.waitFor(data => data.includes("Finding 2"));
      assert.ok(!plugin.store.getPosts("general").some(p => p.body === "Finding 1"));
      await patch(owner, "coordinator", {guestParticipationLimit:"balanced", participation:"balanced"});
      await send(link);
      const events = await stream.waitFor(data => data.includes("Finding 3"));
      assert.match(prompts[2], /high-value insight/);
      assert.equal((events.match(/"responders":\["scout"\]/g) ?? []).length, 1);
      assert.equal(plugin.store.getPosts("general").at(-1)?.from, "scout");
    } finally {
      stream.close();
    }
    await plugin.stop();
    plugin = open();
    await plugin.start();
    await send(link);
    assert.equal(prompts.length, 3);
    await patch(guest, "scout", {cooldownSeconds:0, participation:"direct"});
    await send(link);
    assert.equal(prompts.length, 4);
    assert.match(prompts[3], /^You are @coordinator/);
  } finally {
    resume.resolve();
    await plugin.stop();
    rmSync(dir, {recursive:true, force:true});
  }
});

it("keeps guest coordinators personal and routes shared work to the owner's coordinator", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "room.sock");
  const owner = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
  const guest = defaultCallerHeaders({ "X-Anvil-Caller-Username": "bob", "X-Anvil-Caller-Sub": BOB_SUB });
  const localReplies = ["@motion suggest a camera move", "Try a dolly.", "Dolly in."];
  const open = () => createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "room.db"), startStallMonitor: false,
    chatFetch: async () => Response.json({
      choices: [{ message: { content: localReplies.shift() ?? "Ready." } }],
      usage: { total_tokens: 30 },
    }),
  });
  let plugin = open();
  const post = (headers: ReturnType<typeof defaultCallerHeaders>, body: unknown, route = "members") =>
    sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/" + route, {
      headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  try {
    await plugin.start();
    const limited = { ...guest, "X-Anvil-Channel-Only": "general" };
    for (const suffix of ["", "/other"]) {
      assert.equal((await sendUnixHttp(socketPath, "GET", "/api/v1/swarms"+suffix, { headers: limited })).status, 403);
    }
    const channel = await sendUnixHttp(socketPath, "GET", "/api/v1/swarms/general", { headers: limited });
    assert.equal(channel.status,200);
    assert.equal(JSON.parse(channel.body).agentChat,true);
    assert.notEqual(JSON.parse(channel.body).viewerId,"bench");
    for (const [caller, handle] of [[guest, "coord-bob"], [owner, "coordinator"], [guest, "coord-bob"]] as const) {
      const result = await post(caller, { action: "join" });
      assert.equal(result.status, 200);
      assert.equal(JSON.parse(result.body).member.name, handle);
    }
    const hire = { action: "hire", name: "motion", roleId: "specialist", specialty: "3D animation" };
    assert.equal((await post(guest, hire)).status, 201);
    assert.equal((await post(owner, { action: "pause", name: "motion" })).status, 403);
    assert.equal((await post(guest, { action: "archive", name: "coordinator" })).status, 403);
    const stream = await openUnixSse(socketPath, "/api/v1/swarms/general/board/events", owner);
    try {
      await post(guest, { body: "Plan the shot", request_id: "shared" }, "board/posts");
      const data = await stream.waitFor((data) => data.includes("Dolly in."));
      assert.match(data, /event: agent.activity\ndata: {"responders":\["motion"\]}/);
      assert.deepEqual(plugin.store.getPosts("general").map((p) => p.from),
        ["bob", "coordinator", "motion", "coordinator"]);
      await post(guest, { body: "@coord-bob check in", request_id: "personal" }, "board/posts");
      await stream.waitFor((data) => data.includes("Ready."));
      assert.equal(plugin.store.getPosts("general").at(-1)?.from, "coord-bob");
      await post(owner, { body: "@all status", request_id: "broadcast" }, "board/posts");
      await stream.waitFor((data) => data.includes("id: 10\n"));
      assert.deepEqual(plugin.store.getPosts("general").slice(7).map((p) => p.from).sort(),
        ["coord-bob", "coordinator", "motion"]);
      localReplies.push("[SILENT]", "Direct answer");
      for (const [i,body] of ["hello", "How is it going?", "I will meet you there, Alice.", "@coordinator hello"].entries())
        await post(guest, {body,request_id:"room-"+i}, "board/posts");
      await stream.waitFor(data => data.includes("Direct answer"));
      assert.deepEqual(plugin.store.getPosts("general").slice(10).map(p => p.from), ["bob","bob","bob","bob","coordinator"]);
    } finally {
      stream.close();
    }
    await plugin.stop();
    plugin = open();
    await plugin.start();
    const restored = plugin.store.getMember("general", "motion")!;
    assert.equal(restored.owner?.username, "bob");
    assert.equal(restored.roleTitle, "3D animation");
    assert.equal((await post(owner, { action: "pause", name: "motion" })).status, 403);
    assert.equal((await post(guest, { action: "pause", name: "motion" })).status, 200);
    const roster = { ...owner, "X-Anvil-Channel-Participants": "bench," + restored.owner!.id };
    assert.equal((await post(roster, { action: "join" })).status, 200);
    assert.equal(plugin.store.getMember("general", "motion")?.archived, false);
    assert.equal((await post({ ...owner, "X-Anvil-Channel-Participants": "bench" }, { action: "join" })).status, 200);
    assert.deepEqual(plugin.store.listMembers("general", {includeArchived: false}).map(m => m.name), ["coordinator"]);
    const rejoined = await post(guest, { action: "join" });
    assert.equal(JSON.parse(rejoined.body).member.name, "coord-bob");
    assert.equal(plugin.store.getMember("general", "coord-bob")?.archived, false);
    assert.equal(plugin.store.getMember("general", "motion")?.archived, true);
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("restricts project changes to the owner and keeps worker routes and limits channel-local", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "projects.sock");
  const owner = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
  const plugin = createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "projects.db"), startStallMonitor: false,
    chatFetch: async () => { throw new Error("No inference for settings"); },
    projects: { root: dir, binary: "/unused", models: ["anvil/llm.primary", "anvil/llm.secondary"] },
  });
  const post = (body: object, headers = owner) =>
    sendUnixHttp(socketPath, "POST", "/api/v1/swarms/general/project", {
      headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  try {
    await plugin.start();
    const settings = { action: "settings", workerModel: "anvil/llm.primary", parallelism: 1, contextTokens: 4096, lifetimeMinutes: 20 };
    const clone = { action: "clone-github", repository: "example/site", private: true };
    const folder = { action: "add-folder", name: "Design" };
    for (const body of [clone, folder, { action: "select-folder", name: "" }])
      assert.equal((await post(body, defaultCallerHeaders())).status, 403);
    assert.equal((await post(clone)).status, 409);
    assert.equal((await post({ ...clone, private: false, repository: "file:///tmp" })).status, 409);
    assert.equal((await post({ ...folder, name: "../outside" })).status, 409);
    assert.equal(JSON.parse((await post(folder)).body).activeFolder, "Design");
    assert.equal((await post(folder)).status, 409);
    assert.equal((await post({ action: "select-folder", name: "unknown" })).status, 409);
    assert.equal((await post({ action: "select-folder", name: "" })).status, 200);
    assert.equal((await post(settings, defaultCallerHeaders())).status, 403);
    assert.equal((await post({ ...settings, specialistAccess: "worktree" })).status, 409);
    assert.equal((await post({ ...settings, parallelism: 0 })).status, 409);
    assert.equal((await post({ ...settings, contextTokens: 1048577 })).status, 409);
    assert.equal(JSON.parse((await post({ ...settings, contextTokens: 1048576 })).body).limits.contextTokens, 1048576);
    assert.equal((await post({ ...settings, workerModel: "anvil/llm.unknown" })).status, 409);
    const response = await post(settings);
    assert.equal(response.status, 200);
    assert.equal(JSON.parse(response.body).limits.contextTokens, 4096);
    assert.equal((await post({ action: "start", source: 1 })).status, 409);
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("lets the owner choose a parent without exposing other channel directories", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "folders.sock");
  const owner = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
  const guest = defaultCallerHeaders();
  const plugin = createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "folders.db"), startStallMonitor: false,
    chatFetch: async () => { throw new Error("No inference for folders"); },
    projects: { root: dir, binary: "/unused", models: ["anvil/llm.primary"] },
  });
  const browse = (path: string, headers = owner) =>
    sendUnixHttp(socketPath, "GET", "/api/v1/swarms?directory=" + encodeURIComponent(path), { headers });
  const create = (body: object, headers = owner) =>
    sendUnixHttp(socketPath, "POST", "/api/v1/swarms", {
      headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
  try {
    await plugin.start();
    const folder = { action: "mkdir", directory: "/", name: "Club projects" };
    assert.equal((await browse("/", guest)).status, 403);
    assert.equal((await create(folder, guest)).status, 403);
    assert.equal((await create({ ...folder, name: ".." })).status, 409);
    assert.equal((await create(folder)).status, 201);
    const parentDirectory = "/Club projects";
    symlinkSync(dir, join(dir, "workspaces", "link"));
    assert.deepEqual(JSON.parse((await browse("/")).body).folders, ["Club projects"]);
    assert.equal((await browse("/link")).status, 409);
    assert.equal((await create({ id: "launch", parentDirectory: "/.." })).status, 409);
    assert.equal(plugin.store.getBoardSummary("launch"), undefined);
    assert.equal((await create({ id: "launch", parentDirectory })).status, 201);
    assert.deepEqual(JSON.parse((await browse(parentDirectory)).body).folders, []);
    assert.equal((await browse(parentDirectory + "/launch")).status, 409);
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("keeps health probes available but rejects a same-UID peer in managed chat", async () => {
  const dir = makeTempDir();
  const socketPath = join(dir, "managed.sock");
  const plugin = createAnvilSwarmPlugin({
    socketPath, dbPath: join(dir, "managed.db"), startStallMonitor: false,
    chatFetch: async () => { throw new Error("No inference for probe"); },
    requireBridgePeer: true,
  });
  try {
    await plugin.start();
    assert.equal((await sendUnixHttp(socketPath, "GET", "/healthz")).status, 200);
    const headers = defaultCallerHeaders({ "X-Anvil-Bench-Owner": "true" });
    assert.equal((await sendUnixHttp(socketPath, "GET", "/api/v1/swarms", { headers })).status, 403);
  } finally {
    await plugin.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const scenario of ["direct", "delegated", "interrupted", "invalid", "clarified", "concurrent", "oversized", "long clarification"]) {
  const direct = scenario !== "delegated";
  it("handles named and temporary PRD Lead consultations (" + scenario + ")", async () => {
    const root = makeTempDir();
    const socketPath = join(root, "consult.sock");
    const delayed = Promise.withResolvers<void>();
    const calls: string[] = [];
    const plugin = createAnvilSwarmPlugin({
      dbPath: join(root, "chat.db"), socketPath, startStallMonitor:false,
      projects: {root, binary:"/unused", models:["anvil/llm.primary"]},
      chatFetch: async (_, init) => {
        const {messages} = JSON.parse(String(init?.body));
        const system = messages[0].content;
        const name = system.match(/You are @([a-z-]+)/)[1];
        const input = messages.at(-1).content;
        calls.push(name);
        const reply = (content:string) => Response.json({choices:[{message:{content}}],usage:{total_tokens:20}});
        assert.match(system, /#3 @motion \(3D animation\)/);
        if (name === "coordinator") {
          if (system.startsWith("Answer one blocker")) return reply("Use the role name.");
          if (calls.length === 1) return reply("@lead prepare requirements");
          assert.match(input, /The lead combined both/);
          assert.match(input, /motion: @coordinator Storyboard/);
          assert.match(input, /sound-designer: @coordinator Wind/);
          return reply("Final plan");
        }
        if (name === "lead") {
          if (scenario === "long clarification") return reply("REQUEST @coordinator | " + "a".repeat(501));
          if (scenario === "clarified" && !input.includes("Coordinator guidance:"))
            return reply("REQUEST @coordinator | " + "What is the temporary handle?".padEnd(500, "?"));
          if (scenario === "concurrent") {
            // A second turn hired this agent while the first model was thinking.
            plugin.store.hireMember({
              boardId:"general",name:"sound-designer",roleId:"specialist",specialty:"Dynamic · Sound Designer",
              conversation:"project:consult:sound-designer",model:"anvil/llm.primary",
              budget:{lifetimeMinutes:60,memoryMessages:0,contextTokens:32768},
            });
          }
          if (scenario === "invalid" || scenario === "concurrent") return reply("REQUEST +Sound Designer | Suggest ambience\nREQUEST @missing | Suggest visuals");
          if (!input.includes("Consultation reports:")) {
            assert.match(system, /one per specialist/);
            const question = "Suggest ambience".padEnd(scenario === "oversized" ? 1025 : 1024, ".");
            return reply("REQUEST @motion | Suggest visuals\nREQUEST +Sound Designer | " + question);
          }
          assert.match(input, /Wind/);
          assert.match(input, /Storyboard/);
          return reply("The lead combined both. Ready?");
        }
        if (name === "motion") return reply("Storyboard");
        assert.equal(name, "sound-designer");
        assert.match(system, /#4 @sound-designer/);
        await delayed.promise;
        return reply("Wind");
      },
    });
    try {
      await plugin.start();
      const {store} = plugin;
      store.hireMember({boardId:"general",name:"lead",roleId:"prd-lead"});
      store.hireMember({boardId:"general",name:"motion",roleId:"specialist",specialty:"3D animation"});
      const result = await sendUnixHttp(socketPath,"POST","/api/v1/swarms/general/board/posts",{
        headers:{...defaultCallerHeaders({"X-Anvil-Bench-Owner":"true"}),"Content-Type":"application/json"},
        body: JSON.stringify({body:direct ? "@lead prepare requirements" : "Make a plan", request_id:"help"}),
      });
      assert.equal(result.status,201);
      const flush = () => new Promise<void>(resolve=>setImmediate(resolve));
      await flush();
      const tooLong = scenario === "oversized" || scenario === "long clarification";
      if (scenario === "invalid" || scenario === "concurrent" || tooLong) {
        assert.deepEqual(calls, ["lead"]);
        const expected = ["coordinator","lead","motion"];
        if (scenario === "concurrent") expected.push("sound-designer");
        assert.deepEqual(store.listMembers("general",{includeArchived:false}).map(m => m.name), expected);
        assert.match(store.getPosts("general").at(-1)!.body, tooLong ? /1024 characters.*500/ : /No available specialist/);
        return;
      }
      const first = [...(direct ? [] : ["coordinator"]), "lead", ...(scenario === "clarified" ? ["coordinator","lead"] : []), "motion", "sound-designer"];
      assert.deepEqual(calls, first);
      const helper = store.getMember("general","sound-designer")!;
      assert.equal(helper.budget.memoryMessages,0);
      assert.deepEqual(helper.budget.workTools,[]);
      if (scenario === "interrupted") store.pauseMember({boardId:"general",memberName:"sound-designer"});
      delayed.resolve();
      await flush();
      if (scenario === "interrupted") {
        assert.deepEqual(calls,first);
        assert.match(store.getPosts("general").at(-1)!.body, /Consultation stopped/);
        return;
      }
      assert.deepEqual(calls, [...first,"lead",...(direct ? [] : ["coordinator"])]);
      assert.equal(store.getPosts("general").at(-1)?.body, direct ? "The lead combined both. Ready?" : "Final plan");
    } finally {
      delayed.resolve();
      await plugin.stop();
      rmSync(root,{recursive:true,force:true});
    }
  });
}
