/**
 * Git worktree manager for persistent `anvil.swarm` bot workers.
 *
 * Supports `inherit`, `branch`, and `share` workspace modes with:
 * - Strict path containment and symlink escape rejection
 * - Argv-only `execFileSync("git", ...)` invocation (zero shell interpolation)
 * - Fail-closed `removeWorktree` when uncommitted changes or unmerged commits
 *   exist unless an explicit `force: true` override is provided
 *
 * Designed for Node 24 native type-stripping (zero external dependencies,
 * no TypeScript enums or parameter properties).
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  realpathSync,
} from "node:fs";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";

import { WORKSPACE_MODES } from "./contract.ts";
import type { WorkspaceMode } from "./contract.ts";

export type WorktreeErrorCode =
  | "INVALID_MODE"
  | "INVALID_IDENTIFIER"
  | "INVALID_REF"
  | "INVALID_PATH"
  | "SYMLINK_ESCAPE"
  | "PATH_OUTSIDE_BASE"
  | "NOT_A_GIT_REPO"
  | "UNBORN_HEAD"
  | "WORKTREE_EXISTS"
  | "WORKTREE_NOT_FOUND"
  | "BRANCH_ALREADY_EXISTS"
  | "CANNOT_REMOVE_REPO_ROOT"
  | "DIRTY_WORKTREE"
  | "UNMERGED_COMMITS"
  | "GIT_COMMAND_FAILED";

export class WorktreeError extends Error {
  readonly code: WorktreeErrorCode;

  constructor(code: WorktreeErrorCode, message: string) {
    super(message);
    this.name = "WorktreeError";
    this.code = code;
  }
}

export interface WorktreeManagerOptions {
  /** Path to the primary git repository root. */
  repoRoot: string;
  /**
   * Base directory under which managed `branch` and `share` worktrees are
   * created. Defaults to `<dirname(repoRoot)>/<basename(repoRoot)>.worktrees`.
   */
  worktreesDir?: string;
  /** Default git ref to branch from and compare merge status against. Defaults to `"HEAD"`. */
  defaultBaseRef?: string;
}

export interface CreateWorktreeInput {
  mode: WorkspaceMode;
  boardId: string;
  memberName: string;
  baseRef?: string;
  branchName?: string;
}

export interface WorktreeInfo {
  mode: WorkspaceMode;
  path: string;
  branch: string | null;
  baseRef: string;
  headSha: string | null;
  managed: boolean;
}

export interface ListedWorktree {
  path: string;
  headSha: string | null;
  branch: string | null;
  detached: boolean;
  bare: boolean;
}

export interface WorktreeStatus {
  path: string;
  exists: boolean;
  registered: boolean;
  branch: string | null;
  headSha: string | null;
  dirty: boolean;
  dirtyFiles: string[];
  unmerged: boolean;
  unmergedCommits: number;
}

export interface RemoveWorktreeInput {
  worktreePath: string;
  mode?: WorkspaceMode;
  baseRef?: string;
  branchName?: string;
  deleteBranch?: boolean;
  force?: boolean;
}

export interface RemoveWorktreeResult {
  removed: boolean;
  worktreePath: string;
  branch: string | null;
  branchDeleted: boolean;
  forced: boolean;
  reason?: "inherit";
}

const SAFE_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_REF_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/;
const MAX_BOARD_ID_LEN = 128;

/**
 * Validates `boardId` (rejecting traversal/path-separator/control characters)
 * and deterministically slugs long (`> 64`) or colon-containing identifiers
 * into a safe single path segment & git ref component (`<= 64` chars).
 */
export function slugifyBoardId(boardId: string): string {
  if (
    typeof boardId !== "string" ||
    boardId.trim().length === 0 ||
    boardId.trim() !== boardId ||
    boardId.length > MAX_BOARD_ID_LEN ||
    boardId.includes("\0") ||
    boardId === "." ||
    boardId === ".." ||
    boardId.includes("..") ||
    boardId.includes("/") ||
    boardId.includes("\\")
  ) {
    throw new WorktreeError(
      "INVALID_IDENTIFIER",
      `boardId "${String(boardId)}" must be a non-empty safe identifier without path traversal`,
    );
  }

  if (
    SAFE_SEGMENT_PATTERN.test(boardId) &&
    !boardId.endsWith(".") &&
    !boardId.endsWith(".lock")
  ) {
    return boardId;
  }

  const digest = createHash("sha256").update(boardId).digest("hex").slice(0, 16);
  const prefix = boardId
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/\.+/g, "-")
    .replace(/^[^a-z0-9]+|-+$/g, "")
    .slice(0, 44)
    .replace(/[-._]+$/g, "");
  return prefix.length > 0 ? `${prefix}-${digest}` : `board-${digest}`;
}

function assertWorkspaceMode(mode: unknown): asserts mode is WorkspaceMode {
  if (
    typeof mode !== "string" ||
    !(WORKSPACE_MODES as readonly string[]).includes(mode)
  ) {
    throw new WorktreeError(
      "INVALID_MODE",
      `Unsupported workspace mode "${String(mode)}"`,
    );
  }
}

function assertSafeSegment(value: string, label: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.includes("\0") ||
    value === "." ||
    value === ".." ||
    value.includes("..") ||
    value.includes("/") ||
    value.includes("\\") ||
    !SAFE_SEGMENT_PATTERN.test(value)
  ) {
    throw new WorktreeError(
      "INVALID_IDENTIFIER",
      `${label} "${String(value)}" must be a safe single path segment`,
    );
  }
  return value;
}

function assertSafeGitRef(ref: string, label: string): string {
  if (
    typeof ref !== "string" ||
    ref.length === 0 ||
    ref.includes("\0") ||
    ref.startsWith("-") ||
    ref.startsWith("/") ||
    ref.endsWith("/") ||
    ref.endsWith(".") ||
    ref.endsWith(".lock") ||
    ref.includes("..") ||
    ref.includes("//") ||
    ref.includes("@{") ||
    ref.includes("/.") ||
    !SAFE_REF_PATTERN.test(ref)
  ) {
    throw new WorktreeError(
      "INVALID_REF",
      `${label} "${String(ref)}" is not a valid git ref`,
    );
  }
  return ref;
}

function isWithinDirectory(baseDir: string, candidatePath: string): boolean {
  const rel = relative(baseDir, candidatePath);
  return rel !== "" && rel !== "." && !rel.startsWith("..") && !isAbsolute(rel);
}

function hasTraversalSegment(rawPath: string): boolean {
  if (rawPath.includes("\0")) {
    return true;
  }
  const normalizedParts = rawPath.split(/[\\/]+/);
  return normalizedParts.some((part) => part === "..");
}

/**
 * Resolves a directory path that may not yet exist, verifying that no existing
 * component along the tail is a symlink escaping its expected parent.
 */
function resolveFutureDirectory(rawDir: string): string {
  if (typeof rawDir !== "string" || rawDir.trim().length === 0 || hasTraversalSegment(rawDir)) {
    throw new WorktreeError(
      "INVALID_PATH",
      `Directory path "${String(rawDir)}" is invalid or contains traversal segments`,
    );
  }
  const abs = resolve(rawDir);
  try {
    const leafStat = lstatSync(abs);
    if (leafStat.isSymbolicLink()) {
      throw new WorktreeError(
        "SYMLINK_ESCAPE",
        `worktreesDir "${abs}" must not be a symlink`,
      );
    }
  } catch (err) {
    if (err instanceof WorktreeError) {
      throw err;
    }
    // ENOENT: leaf does not exist yet; continue to ancestor resolution.
  }

  if (existsSync(abs)) {
    return realpathSync(abs);
  }

  const missingSegments: string[] = [];
  let cursor = abs;
  while (!existsSync(cursor)) {
    const parent = dirname(cursor);
    if (parent === cursor) {
      throw new WorktreeError(
        "INVALID_PATH",
        `Cannot resolve base directory "${rawDir}"`,
      );
    }
    missingSegments.unshift(basename(cursor));
    cursor = parent;
  }

  const realAncestor = realpathSync(cursor);
  return join(realAncestor, ...missingSegments);
}

interface GitExecResult {
  ok: boolean;
  status: number;
  stdout: string;
  stderr: string;
}

function runGit(cwd: string, args: readonly string[]): GitExecResult {
  try {
    const stdout = execFileSync("git", [...args], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    return { ok: true, status: 0, stdout, stderr: "" };
  } catch (err) {
    const e = err as {
      status?: number | null;
      stdout?: string | Buffer;
      stderr?: string | Buffer;
      message?: string;
    };
    return {
      ok: false,
      status: typeof e.status === "number" ? e.status : 1,
      stdout: typeof e.stdout === "string" ? e.stdout : e.stdout?.toString("utf8") ?? "",
      stderr: typeof e.stderr === "string" ? e.stderr : e.stderr?.toString("utf8") ?? e.message ?? "",
    };
  }
}

function runGitOrThrow(cwd: string, args: readonly string[], context: string): string {
  const result = runGit(cwd, args);
  if (!result.ok) {
    const detail = result.stderr.trim() || result.stdout.trim() || `exit ${result.status}`;
    throw new WorktreeError(
      "GIT_COMMAND_FAILED",
      `git ${context} failed: ${detail}`,
    );
  }
  return result.stdout;
}

function parseWorktreeListPorcelain(output: string): ListedWorktree[] {
  const entries: ListedWorktree[] = [];
  const blocks = output
    .split(/\r?\n\r?\n/)
    .map((block) => block.trim())
    .filter((block) => block.length > 0);

  for (const block of blocks) {
    let worktreePath = "";
    let headSha: string | null = null;
    let branch: string | null = null;
    let detached = false;
    let bare = false;

    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("worktree ")) {
        worktreePath = line.slice("worktree ".length).trim();
      } else if (line.startsWith("HEAD ")) {
        headSha = line.slice("HEAD ".length).trim() || null;
      } else if (line.startsWith("branch ")) {
        const rawRef = line.slice("branch ".length).trim();
        branch = rawRef.startsWith("refs/heads/")
          ? rawRef.slice("refs/heads/".length)
          : rawRef;
      } else if (line === "detached") {
        detached = true;
      } else if (line === "bare") {
        bare = true;
      }
    }

    if (worktreePath.length > 0) {
      const canonicalPath = existsSync(worktreePath)
        ? realpathSync(worktreePath)
        : resolve(worktreePath);
      entries.push({
        path: canonicalPath,
        headSha,
        branch,
        detached,
        bare,
      });
    }
  }

  return entries;
}

export class WorktreeManager {
  readonly #repoRoot: string;
  readonly #worktreesDir: string;
  readonly #defaultBaseRef: string;
  readonly #managedBranches = new Map<string, string>();

  constructor(options: WorktreeManagerOptions) {
    if (
      !options ||
      typeof options.repoRoot !== "string" ||
      options.repoRoot.trim().length === 0 ||
      hasTraversalSegment(options.repoRoot)
    ) {
      throw new WorktreeError(
        "INVALID_PATH",
        "repoRoot must be a valid path without traversal segments",
      );
    }

    const absRepoRoot = resolve(options.repoRoot);
    if (!existsSync(absRepoRoot)) {
      throw new WorktreeError(
        "NOT_A_GIT_REPO",
        `Repository path "${absRepoRoot}" does not exist`,
      );
    }

    const realRepoRoot = realpathSync(absRepoRoot);
    const topLevel = runGit(realRepoRoot, ["rev-parse", "--show-toplevel"]);
    if (!topLevel.ok || topLevel.stdout.trim().length === 0) {
      throw new WorktreeError(
        "NOT_A_GIT_REPO",
        `"${realRepoRoot}" is not a git repository`,
      );
    }
    this.#repoRoot = realpathSync(topLevel.stdout.trim());

    const defaultDir = join(
      dirname(this.#repoRoot),
      `${basename(this.#repoRoot)}.worktrees`,
    );
    const resolvedWorktreesDir = resolveFutureDirectory(
      options.worktreesDir ?? defaultDir,
    );
    if (resolvedWorktreesDir === this.#repoRoot) {
      throw new WorktreeError(
        "INVALID_PATH",
        "worktreesDir must not equal repoRoot",
      );
    }
    this.#worktreesDir = resolvedWorktreesDir;

    this.#defaultBaseRef = assertSafeGitRef(
      options.defaultBaseRef ?? "HEAD",
      "defaultBaseRef",
    );
  }

  get repoRoot(): string {
    return this.#repoRoot;
  }

  get worktreesDir(): string {
    return this.#worktreesDir;
  }

  get defaultBaseRef(): string {
    return this.#defaultBaseRef;
  }

  /**
   * Validates that `targetPath` has no `..` traversal, contains no symlink
   * components escaping `worktreesDir`, and resolves strictly inside
   * `worktreesDir`.
   */
  validateManagedPath(targetPath: string): string {
    if (
      typeof targetPath !== "string" ||
      targetPath.trim().length === 0 ||
      hasTraversalSegment(targetPath)
    ) {
      throw new WorktreeError(
        "INVALID_PATH",
        `Worktree path "${String(targetPath)}" is invalid or contains traversal segments`,
      );
    }

    const candidate = isAbsolute(targetPath)
      ? resolve(targetPath)
      : resolve(this.#worktreesDir, targetPath);

    const baseReal = existsSync(this.#worktreesDir)
      ? realpathSync(this.#worktreesDir)
      : this.#worktreesDir;

    if (candidate === this.#repoRoot) {
      throw new WorktreeError(
        "CANNOT_REMOVE_REPO_ROOT",
        `Refusing to treat repository root "${this.#repoRoot}" as a managed worktree path`,
      );
    }

    if (!isWithinDirectory(baseReal, candidate)) {
      throw new WorktreeError(
        "PATH_OUTSIDE_BASE",
        `Worktree path "${candidate}" escapes worktreesDir "${baseReal}"`,
      );
    }

    // Walk every path segment below worktreesDir to reject symlinks even when
    // the final target does not yet exist.
    const rel = relative(baseReal, candidate);
    const segments = rel.split(sep).filter((part) => part.length > 0);
    let cursor = baseReal;
    for (const segment of segments) {
      if (segment === "." || segment === "..") {
        throw new WorktreeError(
          "INVALID_PATH",
          `Worktree path "${targetPath}" contains illegal segment "${segment}"`,
        );
      }
      cursor = join(cursor, segment);
      if (existsSync(cursor)) {
        const stat = lstatSync(cursor);
        if (stat.isSymbolicLink()) {
          throw new WorktreeError(
            "SYMLINK_ESCAPE",
            `Worktree path component "${cursor}" is a symlink (rejected fail-closed)`,
          );
        }
        const realCursor = realpathSync(cursor);
        if (!isWithinDirectory(baseReal, realCursor)) {
          throw new WorktreeError(
            "SYMLINK_ESCAPE",
            `Worktree path "${cursor}" resolves outside worktreesDir "${baseReal}"`,
          );
        }
      } else {
        // Also check dangling symlinks via lstatSync.
        try {
          const stat = lstatSync(cursor);
          if (stat.isSymbolicLink()) {
            throw new WorktreeError(
              "SYMLINK_ESCAPE",
              `Worktree path component "${cursor}" is a dangling symlink (rejected fail-closed)`,
            );
          }
        } catch (err) {
          if (err instanceof WorktreeError) {
            throw err;
          }
          // ENOENT: path component does not exist yet.
        }
      }
    }

    return candidate;
  }

  listWorktrees(): ListedWorktree[] {
    const out = runGitOrThrow(
      this.#repoRoot,
      ["worktree", "list", "--porcelain"],
      "worktree list",
    );
    return parseWorktreeListPorcelain(out);
  }

  #currentBranch(dir: string): string | null {
    const res = runGit(dir, ["symbolic-ref", "--quiet", "--short", "HEAD"]);
    if (!res.ok) {
      return null;
    }
    const name = res.stdout.trim();
    return name.length > 0 ? name : null;
  }

  #headSha(dir: string): string {
    return runGitOrThrow(dir, ["rev-parse", "--verify", "HEAD"], "rev-parse HEAD").trim();
  }

  #tryHeadSha(dir: string): string | null {
    const res = runGit(dir, ["rev-parse", "--verify", "HEAD"]);
    if (!res.ok) {
      return null;
    }
    const sha = res.stdout.trim();
    return sha.length > 0 ? sha : null;
  }

  #hasCommit(ref: string): boolean {
    const res = runGit(this.#repoRoot, [
      "rev-parse",
      "--verify",
      "--quiet",
      `${ref}^{commit}`,
    ]);
    return res.ok;
  }

  #countUnmergedCommits(commitRef: string, baseRef: string): {
    unmerged: boolean;
    unmergedCommits: number;
  } {
    const baseSha = runGitOrThrow(
      this.#repoRoot,
      ["rev-parse", "--verify", `${baseRef}^{commit}`],
      "rev-parse baseRef",
    ).trim();
    const targetSha = runGitOrThrow(
      this.#repoRoot,
      ["rev-parse", "--verify", `${commitRef}^{commit}`],
      "rev-parse commitRef",
    ).trim();

    const ancestorCheck = runGit(this.#repoRoot, [
      "merge-base",
      "--is-ancestor",
      targetSha,
      baseSha,
    ]);

    if (ancestorCheck.ok) {
      return { unmerged: false, unmergedCommits: 0 };
    }
    if (ancestorCheck.status === 1) {
      const countOut = runGitOrThrow(
        this.#repoRoot,
        ["rev-list", "--count", `${baseSha}..${targetSha}`],
        "rev-list --count",
      ).trim();
      const parsedCount = Number.parseInt(countOut, 10);
      return {
        unmerged: true,
        unmergedCommits:
          Number.isSafeInteger(parsedCount) && parsedCount > 0 ? parsedCount : 1,
      };
    }
    throw new WorktreeError(
      "GIT_COMMAND_FAILED",
      `Failed to verify merge ancestry for "${commitRef}": ${ancestorCheck.stderr.trim()}`,
    );
  }

  /**
   * Prunes stale git worktree administrative metadata in `repoRoot`.
   */
  pruneWorktrees(): void {
    runGitOrThrow(this.#repoRoot, ["worktree", "prune"], "worktree prune");
  }

  #branchExists(branchName: string): boolean {
    const res = runGit(this.#repoRoot, [
      "show-ref",
      "--verify",
      "--quiet",
      `refs/heads/${branchName}`,
    ]);
    return res.ok;
  }

  #ensureWorktreesDir(): string {
    let dirExists = false;
    try {
      const stat = lstatSync(this.#worktreesDir);
      if (stat.isSymbolicLink()) {
        throw new WorktreeError(
          "SYMLINK_ESCAPE",
          `worktreesDir "${this.#worktreesDir}" must not be a symlink`,
        );
      }
      dirExists = true;
    } catch (err) {
      if (err instanceof WorktreeError) {
        throw err;
      }
      // ENOENT: directory does not exist yet.
    }

    if (!dirExists) {
      mkdirSync(this.#worktreesDir, { recursive: true });
    }
    const stat = lstatSync(this.#worktreesDir);
    if (stat.isSymbolicLink()) {
      throw new WorktreeError(
        "SYMLINK_ESCAPE",
        `worktreesDir "${this.#worktreesDir}" must not be a symlink`,
      );
    }
    return realpathSync(this.#worktreesDir);
  }

  /**
   * Provisions a workspace for a swarm bot in `inherit`, `branch`, or `share` mode:
   * - `inherit`: returns the primary repository root directly (`managed: false`).
   * - `branch`: creates an isolated git worktree on a dedicated new branch.
   * - `share`: creates an isolated detached-HEAD working copy git worktree.
   */
  createWorktree(input: CreateWorktreeInput): WorktreeInfo {
    assertWorkspaceMode(input.mode);
    const boardSlug = slugifyBoardId(input.boardId);
    const memberSlug = assertSafeSegment(input.memberName, "memberName");
    const baseRef = assertSafeGitRef(
      input.baseRef ?? this.#defaultBaseRef,
      "baseRef",
    );

    if (input.mode === "inherit") {
      return {
        mode: "inherit",
        path: this.#repoRoot,
        branch: this.#currentBranch(this.#repoRoot),
        baseRef,
        headSha: this.#tryHeadSha(this.#repoRoot),
        managed: false,
      };
    }

    if (this.#tryHeadSha(this.#repoRoot) === null && !this.#hasCommit(baseRef)) {
      throw new WorktreeError(
        "UNBORN_HEAD",
        `Cannot create "${input.mode}" worktree from unborn HEAD (repository "${this.#repoRoot}" has no commits for baseRef "${baseRef}")`,
      );
    }

    const baseDir = this.#ensureWorktreesDir();
    const boardDir = this.validateManagedPath(join(baseDir, boardSlug));
    if (!existsSync(boardDir)) {
      mkdirSync(boardDir, { recursive: true });
    } else {
      const stat = lstatSync(boardDir);
      if (stat.isSymbolicLink()) {
        throw new WorktreeError(
          "SYMLINK_ESCAPE",
          `Board worktree directory "${boardDir}" is a symlink`,
        );
      }
    }

    const worktreePath = this.validateManagedPath(join(boardDir, memberSlug));
    if (existsSync(worktreePath)) {
      throw new WorktreeError(
        "WORKTREE_EXISTS",
        `Worktree path "${worktreePath}" already exists`,
      );
    }

    if (input.mode === "branch") {
      const branchName = assertSafeGitRef(
        input.branchName ?? `swarm/${boardSlug}/${memberSlug}`,
        "branchName",
      );
      if (this.#branchExists(branchName)) {
        throw new WorktreeError(
          "BRANCH_ALREADY_EXISTS",
          `Branch "${branchName}" already exists`,
        );
      }
      runGitOrThrow(
        this.#repoRoot,
        ["worktree", "add", "-b", branchName, "--", worktreePath, baseRef],
        "worktree add -b",
      );
      const realWt = realpathSync(worktreePath);
      this.#managedBranches.set(realWt, branchName);
      return {
        mode: "branch",
        path: realWt,
        branch: branchName,
        baseRef,
        headSha: this.#headSha(realWt),
        managed: true,
      };
    }

    // `share` mode: isolated detached-HEAD working copy of `baseRef`.
    runGitOrThrow(
      this.#repoRoot,
      ["worktree", "add", "--detach", "--", worktreePath, baseRef],
      "worktree add --detach",
    );
    const realWt = realpathSync(worktreePath);
    return {
      mode: "share",
      path: realWt,
      branch: null,
      baseRef,
      headSha: this.#headSha(realWt),
      managed: true,
    };
  }

  /**
   * Inspects a managed worktree for dirty working-tree changes and unmerged
   * commits relative to `baseRef` (default `defaultBaseRef`).
   */
  inspectWorktree(
    worktreePath: string,
    options?: { baseRef?: string },
  ): WorktreeStatus {
    const validatedPath = this.validateManagedPath(worktreePath);
    const baseRef = assertSafeGitRef(
      options?.baseRef ?? this.#defaultBaseRef,
      "baseRef",
    );

    const listed = this.listWorktrees();
    const entry = listed.find((wt) => wt.path === validatedPath);
    const exists = existsSync(validatedPath);

    if (!exists || !entry) {
      return {
        path: validatedPath,
        exists,
        registered: Boolean(entry),
        branch: entry?.branch ?? null,
        headSha: entry?.headSha ?? null,
        dirty: false,
        dirtyFiles: [],
        unmerged: false,
        unmergedCommits: 0,
      };
    }

    const statusOut = runGitOrThrow(
      validatedPath,
      ["status", "--porcelain=v1", "--untracked-files=all"],
      "status --porcelain",
    );
    const dirtyFiles = statusOut
      .split(/\r?\n/)
      .map((line) => line.trimEnd())
      .filter((line) => line.length > 0);

    const headSha = this.#headSha(validatedPath);
    const baseSha = runGitOrThrow(
      this.#repoRoot,
      ["rev-parse", "--verify", `${baseRef}^{commit}`],
      "rev-parse baseRef",
    ).trim();

    const ancestorCheck = runGit(this.#repoRoot, [
      "merge-base",
      "--is-ancestor",
      headSha,
      baseSha,
    ]);

    let unmerged = false;
    let unmergedCommits = 0;
    if (ancestorCheck.ok) {
      unmerged = false;
      unmergedCommits = 0;
    } else if (ancestorCheck.status === 1) {
      unmerged = true;
      const countOut = runGitOrThrow(
        this.#repoRoot,
        ["rev-list", "--count", `${baseSha}..${headSha}`],
        "rev-list --count",
      ).trim();
      const parsedCount = Number.parseInt(countOut, 10);
      unmergedCommits = Number.isSafeInteger(parsedCount) && parsedCount > 0 ? parsedCount : 1;
    } else {
      throw new WorktreeError(
        "GIT_COMMAND_FAILED",
        `Failed to verify merge ancestry for "${validatedPath}": ${ancestorCheck.stderr.trim()}`,
      );
    }

    return {
      path: validatedPath,
      exists: true,
      registered: true,
      branch: entry.branch ?? this.#currentBranch(validatedPath),
      headSha,
      dirty: dirtyFiles.length > 0,
      dirtyFiles,
      unmerged,
      unmergedCommits,
    };
  }

  /**
   * Removes a managed git worktree. Fails closed when the worktree has dirty
   * uncommitted changes OR unmerged commits relative to `baseRef` unless
   * `force: true` is explicitly passed.
   */
  removeWorktree(input: RemoveWorktreeInput): RemoveWorktreeResult {
    const force = input.force === true;
    const deleteBranch = input.deleteBranch ?? true;

    if (input.mode === "inherit") {
      if (
        typeof input.worktreePath !== "string" ||
        input.worktreePath.trim().length === 0 ||
        hasTraversalSegment(input.worktreePath)
      ) {
        throw new WorktreeError(
          "INVALID_PATH",
          `Worktree path "${String(input.worktreePath)}" is invalid or contains traversal segments`,
        );
      }
      const candidate = resolve(input.worktreePath);
      const realCandidate = existsSync(candidate) ? realpathSync(candidate) : candidate;
      if (realCandidate === this.#repoRoot) {
        return {
          removed: false,
          worktreePath: this.#repoRoot,
          branch: this.#currentBranch(this.#repoRoot),
          branchDeleted: false,
          forced: false,
          reason: "inherit",
        };
      }
    }

    const validatedPath = this.validateManagedPath(input.worktreePath);
    const baseRef = assertSafeGitRef(
      input.baseRef ?? this.#defaultBaseRef,
      "baseRef",
    );
    const explicitBranch =
      input.branchName !== undefined
        ? assertSafeGitRef(input.branchName, "branchName")
        : null;
    const hasManagedTracking = this.#managedBranches.has(validatedPath);
    const trackedBranch =
      explicitBranch ?? this.#managedBranches.get(validatedPath) ?? null;

    const status = this.inspectWorktree(validatedPath, {
      baseRef,
    });
    const branchToDelete = status.branch ?? trackedBranch;

    if (!status.exists) {
      if (!status.registered && !hasManagedTracking) {
        throw new WorktreeError(
          "WORKTREE_NOT_FOUND",
          `Path "${validatedPath}" is not a registered git worktree of "${this.#repoRoot}"`,
        );
      }

      if (
        !force &&
        deleteBranch &&
        branchToDelete !== null &&
        this.#branchExists(branchToDelete)
      ) {
        const branchMerge = this.#countUnmergedCommits(
          `refs/heads/${branchToDelete}`,
          baseRef,
        );
        if (branchMerge.unmerged) {
          throw new WorktreeError(
            "UNMERGED_COMMITS",
            `Refusing to delete managed branch "${branchToDelete}" with ${branchMerge.unmergedCommits} unmerged commit(s) relative to "${baseRef}"; merge first or pass force: true`,
          );
        }
      }

      this.pruneWorktrees();

      let branchDeleted = false;
      if (
        deleteBranch &&
        branchToDelete !== null &&
        this.#branchExists(branchToDelete)
      ) {
        runGitOrThrow(
          this.#repoRoot,
          ["branch", "-D", "--", branchToDelete],
          "branch -D",
        );
        branchDeleted = true;
      }

      this.#managedBranches.delete(validatedPath);
      return {
        removed: true,
        worktreePath: validatedPath,
        branch: branchToDelete,
        branchDeleted,
        forced: force,
      };
    }

    if (!status.registered) {
      throw new WorktreeError(
        "WORKTREE_NOT_FOUND",
        `Path "${validatedPath}" is not a registered git worktree of "${this.#repoRoot}"`,
      );
    }

    if (!force && status.dirty) {
      throw new WorktreeError(
        "DIRTY_WORKTREE",
        `Refusing to remove dirty worktree "${validatedPath}" (${status.dirtyFiles.length} uncommitted change(s)); commit/clean or pass force: true`,
      );
    }

    if (!force && status.unmerged) {
      throw new WorktreeError(
        "UNMERGED_COMMITS",
        `Refusing to remove worktree "${validatedPath}" with ${status.unmergedCommits} unmerged commit(s) relative to "${baseRef}"; merge first or pass force: true`,
      );
    }

    // If the worktree was detached off its tracked managed branch, verify the
    // tracked branch itself has no unmerged commits before deleting it.
    if (
      !force &&
      deleteBranch &&
      status.branch === null &&
      branchToDelete !== null &&
      this.#branchExists(branchToDelete)
    ) {
      const branchMerge = this.#countUnmergedCommits(
        `refs/heads/${branchToDelete}`,
        baseRef,
      );
      if (branchMerge.unmerged) {
        throw new WorktreeError(
          "UNMERGED_COMMITS",
          `Refusing to delete detached managed branch "${branchToDelete}" with ${branchMerge.unmergedCommits} unmerged commit(s) relative to "${baseRef}"; merge first or pass force: true`,
        );
      }
    }

    const removeArgs = force
      ? ["worktree", "remove", "--force", "--", validatedPath]
      : ["worktree", "remove", "--", validatedPath];
    runGitOrThrow(this.#repoRoot, removeArgs, "worktree remove");
    this.pruneWorktrees();

    let branchDeleted = false;
    if (
      deleteBranch &&
      branchToDelete !== null &&
      this.#branchExists(branchToDelete)
    ) {
      // Merge ancestry against `baseRef` was already verified above (unless
      // `force: true`), so delete with `-D` so deletion agrees with `baseRef`
      // even when `repoRoot`'s HEAD is checked out on a different branch.
      runGitOrThrow(
        this.#repoRoot,
        ["branch", "-D", "--", branchToDelete],
        "branch -D",
      );
      branchDeleted = true;
    }

    this.#managedBranches.delete(validatedPath);

    return {
      removed: true,
      worktreePath: validatedPath,
      branch: branchToDelete,
      branchDeleted,
      forced: force,
    };
  }
}
