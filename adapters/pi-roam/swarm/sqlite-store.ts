/**
 * Persistent `node:sqlite` WAL backing store for `anvil.swarm`.
 *
 * Persists `SwarmStore` state (policy, roles, boards, posts with `#seq`,
 * members including `tokensUsed`/`model`/`budget`/`archived`, budget alert
 * latches, metered opt-ins, and `hiresByRequestId`) plus `SwarmWakeCarrier`
 * `deliveredWakeKeys` transactionally in SQLite WAL mode with zero external
 * native dependencies.
 *
 * Security invariants:
 * - Default path `/sandbox/data/d/anvil-swarm/swarm.db` (dir `0700`, file `0600`).
 * - Rejects relative paths, SQLite URI strings, traversal (`..`), symlinked
 *   ancestor directories, symlinked DB/WAL/SHM/journal leaves, and non-regular
 *   files via component-by-component `lstatSync` + `O_NOFOLLOW` verification
 *   BEFORE opening SQLite (fail-closed).
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
} from "node:fs";
import { dirname, posix } from "node:path";
import { DatabaseSync } from "node:sqlite";

import type {
  AnvilStateLink,
  BoardPost,
  PolicyConfig,
  RoleBudget,
  RoleSpec,
  SwarmBoard,
  SwarmMember,
  SwarmStatus,
  WorkspaceMode,
} from "./contract.ts";
import { seedStandingRoles } from "./roles.ts";
import { SwarmStore } from "./server.ts";
import type {
  BoardAuxiliaryState,
  HireIdempotencyRecord,
  SwarmStoreEvent,
  SwarmStoreOptions,
  SwarmStoreSnapshot,
} from "./server.ts";
import { SwarmWakeCarrier } from "./wake.ts";
import type { SwarmWakeCarrierOptions, WakeEvent } from "./wake.ts";

export const DEFAULT_SWARM_DB_PATH = "/sandbox/data/d/anvil-swarm/swarm.db";
export const DB_DIR_MODE = 0o700;
export const DB_FILE_MODE = 0o600;
export const SQLITE_BUSY_TIMEOUT_MS = 5000;

export type SqliteSwarmStoreErrorCode =
  | "UNSAFE_PATH"
  | "DATABASE_ERROR"
  | "STORE_CLOSED";

export class SqliteSwarmStoreError extends Error {
  readonly code: SqliteSwarmStoreErrorCode;

  constructor(code: SqliteSwarmStoreErrorCode, message: string) {
    super(message);
    this.name = "SqliteSwarmStoreError";
    this.code = code;
  }
}

export interface SqliteSwarmStoreOptions extends SwarmStoreOptions {
  /** Absolute filesystem path to `swarm.db`. Default `/sandbox/data/d/anvil-swarm/swarm.db`. */
  readonly dbPath?: string;
  /** Seed the four standing `anvil.state` roles when initializing a brand-new DB. Default `false`. */
  readonly seedRolesOnInit?: boolean;
  /** Optional callback invoked if a background SQLite sync error occurs. */
  readonly onPersistenceError?: (error: unknown, event: SwarmStoreEvent) => void;
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS swarm_meta (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS swarm_roles (
  role_id TEXT PRIMARY KEY,
  role_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS swarm_boards (
  board_id TEXT PRIMARY KEY,
  goal TEXT NOT NULL,
  status TEXT NOT NULL,
  state_link_json TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS swarm_members (
  board_id TEXT NOT NULL,
  name TEXT NOT NULL,
  position INTEGER NOT NULL,
  role_id TEXT NOT NULL,
  role_title TEXT NOT NULL,
  role_source TEXT NOT NULL,
  conversation TEXT,
  workspace_mode TEXT NOT NULL,
  worktree_path TEXT,
  model TEXT,
  budget_json TEXT NOT NULL,
  tokens_used INTEGER NOT NULL,
  paused INTEGER NOT NULL,
  fallback_active INTEGER NOT NULL,
  archived INTEGER NOT NULL,
  joined_at INTEGER NOT NULL,
  owner_json TEXT,
  PRIMARY KEY (board_id, name),
  FOREIGN KEY (board_id) REFERENCES swarm_boards(board_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS swarm_posts (
  board_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  at INTEGER NOT NULL,
  from_name TEXT NOT NULL,
  kind TEXT NOT NULL,
  body TEXT NOT NULL,
  mentions_json TEXT NOT NULL,
  request_id TEXT,
  PRIMARY KEY (board_id, seq),
  FOREIGN KEY (board_id) REFERENCES swarm_boards(board_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_swarm_posts_board_req
  ON swarm_posts(board_id, request_id)
  WHERE request_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS swarm_budget_latches (
  board_id TEXT NOT NULL,
  latch_key TEXT NOT NULL,
  PRIMARY KEY (board_id, latch_key),
  FOREIGN KEY (board_id) REFERENCES swarm_boards(board_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS swarm_metered_opt_ins (
  board_id TEXT NOT NULL,
  member_name TEXT NOT NULL,
  PRIMARY KEY (board_id, member_name),
  FOREIGN KEY (board_id) REFERENCES swarm_boards(board_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS swarm_hires_by_request_id (
  board_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  member_name TEXT NOT NULL,
  payload_key TEXT NOT NULL,
  PRIMARY KEY (board_id, request_id),
  FOREIGN KEY (board_id) REFERENCES swarm_boards(board_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS swarm_delivered_wake_keys (
  dedupe_key TEXT PRIMARY KEY,
  board_id TEXT NOT NULL,
  delivered_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_swarm_wake_keys_board
  ON swarm_delivered_wake_keys(board_id);
`;

const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const O_DIRECTORY = fsConstants.O_DIRECTORY ?? 0;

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

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function assertNoSymlinkSidecar(sidecarPath: string): void {
  const st = tryLstat(sidecarPath);
  if (st === null) {
    return;
  }
  if (st.isSymbolicLink()) {
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `Refusing symlinked SQLite sidecar file "${sidecarPath}"`,
    );
  }
  if (!st.isFile()) {
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `Refusing non-regular SQLite sidecar file "${sidecarPath}"`,
    );
  }
  let fd: number | null = null;
  try {
    fd = openSync(sidecarPath, fsConstants.O_RDONLY | O_NOFOLLOW);
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `SQLite sidecar "${sidecarPath}" is not a regular file`,
      );
    }
  } catch (err) {
    if (err instanceof SqliteSwarmStoreError) {
      throw err;
    }
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `Failed O_NOFOLLOW verification for SQLite sidecar "${sidecarPath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Best-effort close.
      }
    }
  }
}

function tightenSidecarPermissions(dbPath: string): void {
  for (const suffix of ["", "-wal", "-shm", "-journal"]) {
    const candidate = `${dbPath}${suffix}`;
    const st = tryLstat(candidate);
    if (st === null || st.isSymbolicLink() || !st.isFile()) {
      continue;
    }
    let fd: number | null = null;
    try {
      fd = openSync(candidate, fsConstants.O_RDONLY | O_NOFOLLOW);
      if (fstatSync(fd).isFile()) {
        fchmodSync(fd, DB_FILE_MODE);
      }
    } catch {
      // Best-effort permission tightening on sidecars.
    } finally {
      if (fd !== null) {
        try {
          closeSync(fd);
        } catch {
          // Best-effort close.
        }
      }
    }
  }
}

/**
 * Strictly validates `dbPath` and every ancestor directory component before
 * SQLite is opened:
 * - Rejects relative paths, `:memory:`, `file:` URIs, `..` segments, `//`,
 *   trailing slashes, and control characters.
 * - Walks every ancestor component from `/` with `lstatSync` and rejects any
 *   symlinked or non-directory ancestor.
 * - Creates missing parent directories incrementally with `0700` and enforces
 *   `0700` on the leaf DB directory.
 * - Verifies parent dir with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` and leaf
 *   `dbPath` with `O_RDWR | O_CREAT | O_NOFOLLOW` (`0600`), plus `O_NOFOLLOW`
 *   checks on `-wal`, `-shm`, and `-journal` sidecars.
 */
export function ensureSafeSqliteDbPath(dbPath: string): string {
  if (typeof dbPath !== "string" || dbPath.length === 0) {
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      "SQLite database path must be a non-empty absolute path",
    );
  }
  if (dbPath.trim() !== dbPath || hasControlChars(dbPath)) {
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      "SQLite database path contains whitespace or control characters",
    );
  }
  if (!dbPath.startsWith("/") || dbPath === "/" || dbPath.endsWith("/")) {
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `SQLite database path "${dbPath}" must be an absolute file path`,
    );
  }
  if (dbPath.includes("//") || dbPath.includes("\\")) {
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `SQLite database path "${dbPath}" contains forbidden path separators`,
    );
  }

  const segments = dbPath.slice(1).split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `SQLite database path "${dbPath}" contains unsafe traversal segment`,
      );
    }
  }

  const parentSegments = segments.slice(0, -1);
  let currentDir = "";
  for (const seg of parentSegments) {
    currentDir = `${currentDir}/${seg}`;
    const st = tryLstat(currentDir);
    if (st === null) {
      try {
        mkdirSync(currentDir, { mode: DB_DIR_MODE });
      } catch (err) {
        if (
          !(
            typeof err === "object" &&
            err !== null &&
            "code" in err &&
            (err as { code?: unknown }).code === "EEXIST"
          )
        ) {
          throw new SqliteSwarmStoreError(
            "UNSAFE_PATH",
            `Failed to create directory "${currentDir}": ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
      const post = tryLstat(currentDir);
      if (post === null || post.isSymbolicLink() || !post.isDirectory()) {
        throw new SqliteSwarmStoreError(
          "UNSAFE_PATH",
          `Refusing unsafe or symlinked ancestor directory "${currentDir}"`,
        );
      }
    } else if (st.isSymbolicLink()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `Refusing symlinked ancestor directory "${currentDir}" for "${dbPath}"`,
      );
    } else if (!st.isDirectory()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `Ancestor path "${currentDir}" for "${dbPath}" is not a directory`,
      );
    }
  }

  const parentDir = dirname(dbPath);
  // Open parent directory with O_NOFOLLOW | O_DIRECTORY to guard against races.
  let dirFd: number | null = null;
  try {
    dirFd = openSync(parentDir, fsConstants.O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    const dirStat = fstatSync(dirFd);
    if (!dirStat.isDirectory()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `Database parent "${parentDir}" is not a directory`,
      );
    }
    if (parentDir !== "/" && parentDir !== "/tmp") {
      fchmodSync(dirFd, DB_DIR_MODE);
    }
  } catch (err) {
    if (err instanceof SqliteSwarmStoreError) {
      throw err;
    }
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `Failed O_NOFOLLOW directory verification for "${parentDir}": ${err instanceof Error ? err.message : String(err)}`,
    );
  } finally {
    if (dirFd !== null) {
      try {
        closeSync(dirFd);
      } catch {
        // Best-effort close.
      }
    }
  }

  // Check leaf DB file and sidecars with lstatSync before O_NOFOLLOW open.
  const leafStat = tryLstat(dbPath);
  if (leafStat !== null) {
    if (leafStat.isSymbolicLink()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `Refusing symlinked SQLite database path "${dbPath}"`,
      );
    }
    if (!leafStat.isFile()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `Refusing non-regular SQLite database path "${dbPath}"`,
      );
    }
  }

  assertNoSymlinkSidecar(`${dbPath}-wal`);
  assertNoSymlinkSidecar(`${dbPath}-shm`);
  assertNoSymlinkSidecar(`${dbPath}-journal`);

  // Verify and pre-create the leaf database file atomically with O_NOFOLLOW + 0600.
  let fileFd: number | null = null;
  try {
    fileFd = openSync(
      dbPath,
      fsConstants.O_RDWR | fsConstants.O_CREAT | O_NOFOLLOW,
      DB_FILE_MODE,
    );
    const fst = fstatSync(fileFd);
    if (!fst.isFile()) {
      throw new SqliteSwarmStoreError(
        "UNSAFE_PATH",
        `Database leaf "${dbPath}" is not a regular file`,
      );
    }
    fchmodSync(fileFd, DB_FILE_MODE);
  } catch (err) {
    if (err instanceof SqliteSwarmStoreError) {
      throw err;
    }
    throw new SqliteSwarmStoreError(
      "UNSAFE_PATH",
      `Refusing unsafe SQLite database path "${dbPath}" (O_NOFOLLOW failed): ${err instanceof Error ? err.message : String(err)}`,
    );
  } finally {
    if (fileFd !== null) {
      try {
        closeSync(fileFd);
      } catch {
        // Best-effort close.
      }
    }
  }

  return posix.normalize(dbPath);
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === "object" || typeof value === "function") &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function extractBoardIdFromDedupeKey(dedupeKey: string): string {
  const sep = dedupeKey.indexOf("\0");
  return sep > 0 ? dedupeKey.slice(0, sep) : "";
}

interface BoardRow {
  board_id: string;
  goal: string;
  status: string;
  state_link_json: string | null;
}

interface MemberRow {
  board_id: string;
  name: string;
  position: number;
  role_id: string;
  role_title: string;
  role_source: string;
  conversation: string | null;
  workspace_mode: string;
  worktree_path: string | null;
  model: string | null;
  budget_json: string;
  tokens_used: number;
  paused: number;
  fallback_active: number;
  archived: number;
  joined_at: number;
  owner_json: string | null;
}

interface PostRow {
  board_id: string;
  seq: number;
  at: number;
  from_name: string;
  kind: string;
  body: string;
  mentions_json: string;
  request_id: string | null;
}

interface LatchRow {
  board_id: string;
  latch_key: string;
}

interface OptInRow {
  board_id: string;
  member_name: string;
}

interface HireRow {
  board_id: string;
  request_id: string;
  member_name: string;
  payload_key: string;
}

export class SqliteSwarmStore {
  readonly dbPath: string;
  readonly store: SwarmStore;
  readonly #db: DatabaseSync;
  readonly #now: () => number;
  readonly #onPersistenceError?: (error: unknown, event: SwarmStoreEvent) => void;
  #lastPersistenceError: SqliteSwarmStoreError | null = null;
  #closed = false;

  constructor(options: SqliteSwarmStoreOptions = {}) {
    this.#now = options.now ?? (() => Date.now());
    this.#onPersistenceError = options.onPersistenceError;
    this.dbPath = ensureSafeSqliteDbPath(options.dbPath ?? DEFAULT_SWARM_DB_PATH);

    this.#db = new DatabaseSync(this.dbPath);
    try {
      this.#db.exec(`PRAGMA journal_mode = WAL;`);
      this.#db.exec(`PRAGMA busy_timeout = ${SQLITE_BUSY_TIMEOUT_MS};`);
      this.#db.exec(`PRAGMA synchronous = NORMAL;`);
      this.#db.exec(`PRAGMA foreign_keys = ON;`);
      this.#db.exec(SCHEMA_SQL);
      if (!this.#db.prepare("SELECT 1 FROM pragma_table_info('swarm_members') WHERE name='owner_json'").get()) {
        this.#db.exec("ALTER TABLE swarm_members ADD COLUMN owner_json TEXT");
      }
      tightenSidecarPermissions(this.dbPath);

      const loaded = this.#loadSnapshotFromDb();
      if (loaded !== null) {
        this.store = SwarmStore.fromSnapshot(loaded, {
          now: options.now,
          onListenerError: options.onListenerError,
        });
      } else {
        this.store = new SwarmStore({
          policy: options.policy,
          roles: options.roles,
          now: options.now,
          onListenerError: options.onListenerError,
        });
        if (options.seedRolesOnInit) {
          seedStandingRoles(this.store);
        }
        this.#writeFullSnapshot(this.store.exportSnapshot());
      }

      this.store.setPersistenceHook((events) => {
        this.#persistEventsOrRollback(events);
      });
    } catch (err) {
      try {
        this.#db.close();
      } catch {
        // Best-effort close on failed initialization.
      }
      this.#closed = true;
      throw err;
    }
  }

  get closed(): boolean {
    return this.#closed;
  }

  get lastPersistenceError(): SqliteSwarmStoreError | null {
    return this.#lastPersistenceError;
  }

  /**
   * Throws `SqliteSwarmStoreError` if the store is closed or encountered an
   * unrecovered persistence failure.
   */
  assertHealthy(): void {
    this.#assertOpen();
    if (this.#lastPersistenceError !== null) {
      throw this.#lastPersistenceError;
    }
  }

  #persistEventsOrRollback(events: readonly SwarmStoreEvent[]): void {
    if (events.length === 0) {
      return;
    }
    const now = this.#now();
    try {
      this.assertHealthy();
      const syncedAuxBoards = new Set<string>();
      this.#runTransaction(() => {
        for (const event of events) {
          this.#applyStoreEventInTx(event, now, syncedAuxBoards);
        }
      });
    } catch (err) {
      const eventTypes = events.map((e) => e.type).join("+");
      const wrapped =
        err instanceof SqliteSwarmStoreError
          ? err
          : new SqliteSwarmStoreError(
              "DATABASE_ERROR",
              `SQLite persistence failed during ${eventTypes}: ${err instanceof Error ? err.message : String(err)}`,
            );

      // Reconcile in-memory SwarmStore back to the last committed SQLite state
      // so failed writes never diverge memory from disk.
      let reconciled = false;
      if (!this.#closed) {
        try {
          const committed = this.#loadSnapshotFromDb();
          if (committed !== null) {
            this.store.restoreFromSnapshot(committed);
            reconciled = true;
          }
        } catch {
          // Database unreadable; retain sticky error below.
        }
      }
      if (!reconciled) {
        this.#lastPersistenceError = wrapped;
      }

      try {
        this.#onPersistenceError?.(wrapped, events[0]);
      } catch {
        // Never mask the original persistence error.
      }
      throw wrapped;
    }
  }

  #assertOpen(): void {
    if (this.#closed) {
      throw new SqliteSwarmStoreError(
        "STORE_CLOSED",
        `SqliteSwarmStore for "${this.dbPath}" is closed`,
      );
    }
  }

  #runTransaction<T>(fn: () => T): T {
    this.#assertOpen();
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.#db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.#db.exec("ROLLBACK");
      } catch {
        // Ignore rollback failure if transaction already aborted.
      }
      throw err;
    }
  }

  /**
   * Returns the active SQLite `journal_mode` pragma value (expected `"wal"`).
   */
  getJournalMode(): string {
    this.#assertOpen();
    const row = this.#db.prepare("PRAGMA journal_mode").get() as
      | { journal_mode?: string }
      | undefined;
    return String(row?.journal_mode ?? "").toLowerCase();
  }

  #loadSnapshotFromDb(): SwarmStoreSnapshot | null {
    const policyRow = this.#db
      .prepare("SELECT value_json FROM swarm_meta WHERE key = ?")
      .get("policy") as { value_json: string } | undefined;
    if (!policyRow) {
      return null;
    }

    const policy = JSON.parse(policyRow.value_json) as PolicyConfig;

    const roles: Record<string, RoleSpec> = Object.create(null) as Record<
      string,
      RoleSpec
    >;
    const roleRows = this.#db
      .prepare("SELECT role_id, role_json FROM swarm_roles ORDER BY role_id ASC")
      .all() as unknown as Array<{ role_id: string; role_json: string }>;
    for (const row of roleRows) {
      roles[row.role_id] = JSON.parse(row.role_json) as RoleSpec;
    }

    const boards: Record<string, SwarmBoard> = Object.create(null) as Record<
      string,
      SwarmBoard
    >;
    const boardRows = this.#db
      .prepare(
        "SELECT board_id, goal, status, state_link_json FROM swarm_boards ORDER BY board_id ASC",
      )
      .all() as unknown as BoardRow[];

    for (const row of boardRows) {
      const board: SwarmBoard = {
        goal: row.goal,
        status: row.status as SwarmStatus,
        members: [],
        posts: [],
      };
      if (row.state_link_json !== null) {
        board.stateLink = JSON.parse(row.state_link_json) as AnvilStateLink;
      }
      boards[row.board_id] = board;
    }

    const memberRows = this.#db
      .prepare(
        `SELECT board_id, name, position, role_id, role_title, role_source,
                conversation, workspace_mode, worktree_path, model, budget_json,
                tokens_used, paused, fallback_active, archived, joined_at, owner_json
           FROM swarm_members
          ORDER BY board_id ASC, position ASC, name ASC`,
      )
      .all() as unknown as MemberRow[];

    for (const row of memberRows) {
      const board = boards[row.board_id];
      if (!board) {
        continue;
      }
      const member: SwarmMember = {
        name: row.name,
        roleId: row.role_id,
        roleTitle: row.role_title,
        roleSource: row.role_source,
        conversation: row.conversation,
        workspaceMode: row.workspace_mode as WorkspaceMode,
        worktreePath: row.worktree_path,
        model: row.model,
        budget: JSON.parse(row.budget_json) as RoleBudget,
        tokensUsed: Number(row.tokens_used),
        paused: row.paused !== 0,
        fallbackActive: row.fallback_active !== 0,
        archived: row.archived !== 0,
        joinedAt: Number(row.joined_at),
        ...(row.owner_json && { owner: JSON.parse(row.owner_json) }),
      };
      board.members.push(member);
    }

    const postRows = this.#db
      .prepare(
        `SELECT board_id, seq, at, from_name, kind, body, mentions_json, request_id
           FROM swarm_posts
          ORDER BY board_id ASC, seq ASC`,
      )
      .all() as unknown as PostRow[];

    for (const row of postRows) {
      const board = boards[row.board_id];
      if (!board) {
        continue;
      }
      const post: BoardPost = {
        seq: Number(row.seq),
        at: Number(row.at),
        from: row.from_name,
        kind: row.kind as BoardPost["kind"],
        body: row.body,
        mentions: JSON.parse(row.mentions_json) as string[],
        requestId: row.request_id,
      };
      board.posts.push(post);
    }

    const budgetAlertLatches: Record<string, string[]> = Object.create(
      null,
    ) as Record<string, string[]>;
    const latchRows = this.#db
      .prepare(
        "SELECT board_id, latch_key FROM swarm_budget_latches ORDER BY board_id ASC, latch_key ASC",
      )
      .all() as unknown as LatchRow[];
    let hasLatches = false;
    for (const row of latchRows) {
      if (!boards[row.board_id]) {
        continue;
      }
      if (!budgetAlertLatches[row.board_id]) {
        budgetAlertLatches[row.board_id] = [];
      }
      budgetAlertLatches[row.board_id].push(row.latch_key);
      hasLatches = true;
    }

    const meteredOptInMembers: Record<string, string[]> = Object.create(
      null,
    ) as Record<string, string[]>;
    const optInRows = this.#db
      .prepare(
        "SELECT board_id, member_name FROM swarm_metered_opt_ins ORDER BY board_id ASC, member_name ASC",
      )
      .all() as unknown as OptInRow[];
    let hasOptIns = false;
    for (const row of optInRows) {
      if (!boards[row.board_id]) {
        continue;
      }
      if (!meteredOptInMembers[row.board_id]) {
        meteredOptInMembers[row.board_id] = [];
      }
      meteredOptInMembers[row.board_id].push(row.member_name);
      hasOptIns = true;
    }

    const hiresByRequestId: Record<
      string,
      Record<string, HireIdempotencyRecord>
    > = Object.create(null) as Record<
      string,
      Record<string, HireIdempotencyRecord>
    >;
    const hireRows = this.#db
      .prepare(
        `SELECT board_id, request_id, member_name, payload_key
           FROM swarm_hires_by_request_id
          ORDER BY board_id ASC, request_id ASC`,
      )
      .all() as unknown as HireRow[];
    let hasHires = false;
    for (const row of hireRows) {
      if (!boards[row.board_id]) {
        continue;
      }
      if (!hiresByRequestId[row.board_id]) {
        hiresByRequestId[row.board_id] = Object.create(null) as Record<
          string,
          HireIdempotencyRecord
        >;
      }
      hiresByRequestId[row.board_id][row.request_id] = {
        memberName: row.member_name,
        payloadKey: row.payload_key,
      };
      hasHires = true;
    }

    const snapshot: SwarmStoreSnapshot = {
      schemaVersion: 1,
      policy: policy as SwarmStoreSnapshot["policy"],
      roles,
      boards,
    };
    if (hasLatches) {
      snapshot.budgetAlertLatches = budgetAlertLatches;
    }
    if (hasOptIns) {
      snapshot.meteredOptInMembers = meteredOptInMembers;
    }
    if (hasHires) {
      snapshot.hiresByRequestId = hiresByRequestId;
    }
    return snapshot;
  }

  #upsertBoardAuxiliaryRows(
    boardId: string,
    board: Pick<SwarmBoard, "goal" | "status" | "stateLink" | "members"> | BoardAuxiliaryState,
    latches: readonly string[],
    optIns: readonly string[],
    hires: Record<string, HireIdempotencyRecord> | undefined,
    now: number,
  ): void {
    this.#db
      .prepare(
        `INSERT INTO swarm_boards (board_id, goal, status, state_link_json, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(board_id) DO UPDATE SET
           goal = excluded.goal,
           status = excluded.status,
           state_link_json = excluded.state_link_json,
           updated_at = excluded.updated_at`,
      )
      .run(
        boardId,
        board.goal,
        board.status,
        board.stateLink !== undefined ? JSON.stringify(board.stateLink) : null,
        now,
      );

    this.#db.prepare("DELETE FROM swarm_members WHERE board_id = ?").run(boardId);
    const insertMember = this.#db.prepare(
      `INSERT INTO swarm_members (
         board_id, name, position, role_id, role_title, role_source,
         conversation, workspace_mode, worktree_path, model, budget_json,
         tokens_used, paused, fallback_active, archived, joined_at, owner_json
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (let i = 0; i < board.members.length; i += 1) {
      const m = board.members[i];
      insertMember.run(
        boardId,
        m.name,
        i,
        m.roleId,
        m.roleTitle,
        m.roleSource,
        m.conversation,
        m.workspaceMode,
        m.worktreePath,
        m.model,
        JSON.stringify(m.budget),
        m.tokensUsed,
        m.paused ? 1 : 0,
        m.fallbackActive ? 1 : 0,
        m.archived ? 1 : 0,
        m.joinedAt,
        m.owner ? JSON.stringify(m.owner) : null,
      );
    }

    this.#db
      .prepare("DELETE FROM swarm_budget_latches WHERE board_id = ?")
      .run(boardId);
    const insertLatch = this.#db.prepare(
      "INSERT INTO swarm_budget_latches (board_id, latch_key) VALUES (?, ?)",
    );
    for (const latchKey of latches) {
      insertLatch.run(boardId, latchKey);
    }

    this.#db
      .prepare("DELETE FROM swarm_metered_opt_ins WHERE board_id = ?")
      .run(boardId);
    const insertOptIn = this.#db.prepare(
      "INSERT INTO swarm_metered_opt_ins (board_id, member_name) VALUES (?, ?)",
    );
    for (const memberName of optIns) {
      insertOptIn.run(boardId, memberName);
    }

    this.#db
      .prepare("DELETE FROM swarm_hires_by_request_id WHERE board_id = ?")
      .run(boardId);
    if (hires) {
      const insertHire = this.#db.prepare(
        `INSERT INTO swarm_hires_by_request_id (board_id, request_id, member_name, payload_key)
         VALUES (?, ?, ?, ?)`,
      );
      for (const [reqId, rec] of Object.entries(hires)) {
        insertHire.run(boardId, reqId, rec.memberName, rec.payloadKey);
      }
    }
  }

  #insertPostRow(boardId: string, post: BoardPost): void {
    this.#db
      .prepare(
        `INSERT INTO swarm_posts (board_id, seq, at, from_name, kind, body, mentions_json, request_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(board_id, seq) DO UPDATE SET
           at = excluded.at,
           from_name = excluded.from_name,
           kind = excluded.kind,
           body = excluded.body,
           mentions_json = excluded.mentions_json,
           request_id = excluded.request_id`,
      )
      .run(
        boardId,
        post.seq,
        post.at,
        post.from,
        post.kind,
        post.body,
        JSON.stringify(post.mentions),
        post.requestId,
      );
  }

  #writeFullSnapshot(snapshot: SwarmStoreSnapshot): void {
    const now = this.#now();
    this.#runTransaction(() => {
      this.#db
        .prepare(
          `INSERT INTO swarm_meta (key, value_json, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET
             value_json = excluded.value_json,
             updated_at = excluded.updated_at`,
        )
        .run("policy", JSON.stringify(snapshot.policy), now);

      this.#db.exec("DELETE FROM swarm_roles");
      const insertRole = this.#db.prepare(
        "INSERT INTO swarm_roles (role_id, role_json, updated_at) VALUES (?, ?, ?)",
      );
      for (const [roleId, role] of Object.entries(snapshot.roles)) {
        insertRole.run(roleId, JSON.stringify(role), now);
      }

      this.#db.exec("DELETE FROM swarm_boards");
      for (const [boardId, board] of Object.entries(snapshot.boards)) {
        this.#upsertBoardAuxiliaryRows(
          boardId,
          board,
          snapshot.budgetAlertLatches?.[boardId] ?? [],
          snapshot.meteredOptInMembers?.[boardId] ?? [],
          snapshot.hiresByRequestId?.[boardId],
          now,
        );
        for (const post of board.posts) {
          this.#insertPostRow(boardId, post);
        }
      }
    });
    tightenSidecarPermissions(this.dbPath);
  }

  #applyStoreEventInTx(
    event: SwarmStoreEvent,
    now: number,
    syncedAuxBoards: Set<string>,
  ): void {
    switch (event.type) {
      case "board.post":
        this.#insertPostRow(event.boardId, event.post);
        return;

      case "role.upserted":
        this.#db
          .prepare(
            `INSERT INTO swarm_roles (role_id, role_json, updated_at)
             VALUES (?, ?, ?)
             ON CONFLICT(role_id) DO UPDATE SET
               role_json = excluded.role_json,
               updated_at = excluded.updated_at`,
          )
          .run(event.role.roleId, JSON.stringify(event.role), now);
        return;

      case "role.deleted":
        this.#db
          .prepare("DELETE FROM swarm_roles WHERE role_id = ?")
          .run(event.roleId);
        return;

      case "board.updated":
        this.#db
          .prepare(
            `UPDATE swarm_boards
                SET goal = ?, status = ?, state_link_json = ?, updated_at = ?
              WHERE board_id = ?`,
          )
          .run(
            event.board.goal,
            event.board.status,
            event.board.stateLink !== undefined
              ? JSON.stringify(event.board.stateLink)
              : null,
            now,
            event.boardId,
          );
        return;

      case "board.deleted":
        this.#db
          .prepare("DELETE FROM swarm_boards WHERE board_id = ?")
          .run(event.boardId);
        this.#db
          .prepare("DELETE FROM swarm_delivered_wake_keys WHERE board_id = ?")
          .run(event.boardId);
        syncedAuxBoards.delete(event.boardId);
        return;

      case "board.created": {
        const aux = this.store.exportBoardAuxiliaryState(event.boardId);
        if (!aux) {
          return;
        }
        this.#upsertBoardAuxiliaryRows(
          event.boardId,
          aux,
          aux.budgetAlertLatches,
          aux.meteredOptInMembers,
          aux.hiresByRequestId,
          now,
        );
        syncedAuxBoards.add(event.boardId);
        for (const post of event.board.posts) {
          this.#insertPostRow(event.boardId, post);
        }
        return;
      }

      case "member.updated": {
        if (syncedAuxBoards.has(event.boardId)) {
          return;
        }
        const aux = this.store.exportBoardAuxiliaryState(event.boardId);
        if (!aux) {
          return;
        }
        this.#upsertBoardAuxiliaryRows(
          event.boardId,
          aux,
          aux.budgetAlertLatches,
          aux.meteredOptInMembers,
          aux.hiresByRequestId,
          now,
        );
        syncedAuxBoards.add(event.boardId);
        return;
      }

      case "member.budget_limit":
        // Persisted atomically alongside board.post and member.updated in the same transaction.
        return;

      case "policy.updated": {
        this.#db
          .prepare(
            `INSERT INTO swarm_meta (key, value_json, updated_at)
             VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET
               value_json = excluded.value_json,
               updated_at = excluded.updated_at`,
          )
          .run("policy", JSON.stringify(event.policy), now);

        for (const boardId of this.store.listBoardIds()) {
          const aux = this.store.exportBoardAuxiliaryState(boardId);
          if (!aux) {
            continue;
          }
          this.#upsertBoardAuxiliaryRows(
            aux.boardId,
            aux,
            aux.budgetAlertLatches,
            aux.meteredOptInMembers,
            aux.hiresByRequestId,
            now,
          );
          syncedAuxBoards.add(boardId);
        }
        return;
      }
    }
  }

  /**
   * Forces a complete transactional write of the current `SwarmStore` snapshot.
   */
  persistSnapshot(): void {
    this.#assertOpen();
    this.#writeFullSnapshot(this.store.exportSnapshot());
  }

  // ---------------------------------------------------------------------------
  // Wake Deduplication Key Persistence (`SwarmWakeCarrier`)
  // ---------------------------------------------------------------------------

  loadDeliveredWakeKeys(): string[] {
    this.#assertOpen();
    const rows = this.#db
      .prepare(
        "SELECT dedupe_key FROM swarm_delivered_wake_keys ORDER BY dedupe_key ASC",
      )
      .all() as unknown as Array<{ dedupe_key: string }>;
    return rows.map((row) => row.dedupe_key);
  }

  recordDeliveredWakeKey(
    boardId: string,
    dedupeKey: string,
    deliveredAt?: number,
  ): void {
    this.#runTransaction(() => {
      this.#db
        .prepare(
          `INSERT OR IGNORE INTO swarm_delivered_wake_keys (dedupe_key, board_id, delivered_at)
           VALUES (?, ?, ?)`,
        )
        .run(dedupeKey, boardId, deliveredAt ?? this.#now());
    });
  }

  deleteDeliveredWakeKey(dedupeKey: string): void {
    this.#runTransaction(() => {
      this.#db
        .prepare("DELETE FROM swarm_delivered_wake_keys WHERE dedupe_key = ?")
        .run(dedupeKey);
    });
  }

  purgeDeliveredWakeKeys(boardId: string): void {
    this.#runTransaction(() => {
      this.#db
        .prepare("DELETE FROM swarm_delivered_wake_keys WHERE board_id = ?")
        .run(boardId);
    });
  }

  syncDeliveredWakeKeys(keys: Iterable<string>): void {
    const now = this.#now();
    this.#runTransaction(() => {
      this.#db.exec("DELETE FROM swarm_delivered_wake_keys");
      const insert = this.#db.prepare(
        `INSERT OR IGNORE INTO swarm_delivered_wake_keys (dedupe_key, board_id, delivered_at)
         VALUES (?, ?, ?)`,
      );
      for (const key of keys) {
        if (typeof key === "string" && key.length > 0) {
          insert.run(key, extractBoardIdFromDedupeKey(key), now);
        }
      }
    });
  }

  /**
   * Creates a `SwarmWakeCarrier` rehydrated with all persisted
   * `deliveredWakeKeys` from `swarm.db` and automatically persists new wake
   * deliveries (rolling them back cleanly if `options.onWake` fails).
   */
  createWakeCarrier(
    options: Omit<SwarmWakeCarrierOptions, "store" | "initialDeliveredKeys"> = {},
  ): SwarmWakeCarrier {
    this.#assertOpen();
    const initialDeliveredKeys = this.loadDeliveredWakeKeys();
    const userOnWake = options.onWake;

    return new SwarmWakeCarrier({
      ...options,
      store: this.store,
      initialDeliveredKeys,
      onWake: (event: WakeEvent) => {
        if (!this.#closed) {
          this.recordDeliveredWakeKey(event.boardId, event.dedupeKey, event.at);
        }
        if (!userOnWake) {
          return;
        }
        try {
          const result: unknown = userOnWake(event);
          if (isPromiseLike(result)) {
            return Promise.resolve(result).then(
              () => undefined,
              (err: unknown) => {
                if (!this.#closed) {
                  try {
                    this.deleteDeliveredWakeKey(event.dedupeKey);
                  } catch {
                    // Best-effort rollback on async failure.
                  }
                }
                throw err;
              },
            );
          }
          return;
        } catch (err) {
          if (!this.#closed) {
            try {
              this.deleteDeliveredWakeKey(event.dedupeKey);
            } catch {
              // Best-effort rollback on sync failure.
            }
          }
          throw err;
        }
      },
    });
  }

  /**
   * Unsubscribes from `SwarmStore`, tightens DB/WAL permissions, and closes
   * the SQLite database connection cleanly. Idempotent.
   */
  close(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    try {
      this.#db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    } catch {
      // Best-effort checkpoint before closing.
    }
    try {
      this.#db.close();
    } finally {
      tightenSidecarPermissions(this.dbPath);
    }
  }
}
