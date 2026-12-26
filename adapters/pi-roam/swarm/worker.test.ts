import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROLE_SOURCE_ANVIL_STATE } from "./contract.ts";
import type { RoleSpec } from "./contract.ts";
import { SwarmStore } from "./server.ts";
import {
  ROLE_PROMPT_SECTION_ID,
  SwarmWorkerExtension,
  WorkerExtensionError,
  createSwarmWorkerExtension,
} from "./worker.ts";
import type {
  AgentKindHandle,
  DurablePromptBuilder,
} from "./worker.ts";
import { WorktreeError, WorktreeManager } from "./worktree.ts";

class FakePromptBuilder implements DurablePromptBuilder {
  readonly conversationId: string;
  readonly sections = new Map<string, string>();

  constructor(conversationId: string) {
    this.conversationId = conversationId;
  }

  section(id: string, content: string): void {
    this.sections.set(id, content);
  }

  getSection(id: string): string | undefined {
    return this.sections.get(id);
  }
}

class FakeAgentKind implements AgentKindHandle {
  readonly conversationId: string;
  toolsHistory: string[][] = [];
  modelHistory: string[] = [];
  currentTools: string[] = [];
  currentModel: string | null = null;

  constructor(conversationId: string) {
    this.conversationId = conversationId;
  }

  setTools(allowedTools: readonly string[]): void {
    const copy = [...allowedTools];
    this.currentTools = copy;
    this.toolsHistory.push(copy);
  }

  setModel(model: string): void {
    this.currentModel = model;
    this.modelHistory.push(model);
  }

  getModel(): string | null {
    return this.currentModel;
  }

  getTools(): readonly string[] {
    return [...this.currentTools];
  }
}

function makeRole(overrides: Partial<RoleSpec> = {}): RoleSpec {
  return {
    roleId: "implementer",
    title: "Implementer",
    source: ROLE_SOURCE_ANVIL_STATE,
    instructions: "IMPLEMENTER-ONLY-SECRET-INSTRUCTIONS: write code and run tests.",
    tools: ["read_file", "edit_file", "run_command"],
    workspaceMode: "branch",
    model: "anvil/llm.primary",
    budget: {
      allowedProviders: ["anvil"],
      maxTokens: 200000,
      onLimit: "pause",
    },
    wakeOn: ["mention"],
    memoryScope: "swarm",
    ...overrides,
  };
}

function runGit(cwd: string, args: readonly string[]): string {
  return execFileSync("git", [...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function createTempGitRepo(): {
  rootDir: string;
  repoRoot: string;
  worktreesDir: string;
  cleanup: () => void;
} {
  const rootDir = realpathSync(mkdtempSync(join(tmpdir(), "anvil-swarm-wt-")));
  const repoRoot = join(rootDir, "repo");
  const worktreesDir = join(rootDir, "worktrees");

  runGit(rootDir, ["init", "-b", "main", repoRoot]);
  runGit(repoRoot, ["config", "user.name", "Bench Operator"]);
  runGit(repoRoot, ["config", "user.email", "operator@example.test"]);
  runGit(repoRoot, ["config", "commit.gpgsign", "false"]);

  writeFileSync(join(repoRoot, "README.md"), "# Example Bench Repo\n", "utf8");
  runGit(repoRoot, ["add", "README.md"]);
  runGit(repoRoot, ["commit", "-m", "initial commit"]);

  return {
    rootDir,
    repoRoot: realpathSync(repoRoot),
    worktreesDir,
    cleanup: () => {
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}

describe("worker.ts — isolated section() prompts, setTools allowlists, and budget hooks", () => {
  it("injects each bot's role prompt strictly into its own section() with zero sibling bleed", async () => {
    const store = new SwarmStore();
    const implRole = makeRole({
      roleId: "implementer",
      title: "Implementer",
      instructions: "ONLY_FOR_IMPLEMENTER: edit source files in your branch.",
      tools: ["read_file", "edit_file", "run_command"],
    });
    const verifierRole = makeRole({
      roleId: "verifier",
      title: "Verifier",
      instructions: "ONLY_FOR_VERIFIER: inspect diffs read-only and verify proofs.",
      tools: ["read_file", "run_tests"],
      workspaceMode: "inherit",
    });

    store.putRole(implRole);
    store.putRole(verifierRole);
    store.createBoard({ boardId: "board-1", goal: "Ship T403" });

    const ext = createSwarmWorkerExtension({ store });
    const implAgent = new FakeAgentKind("conv-impl-1");
    const verifierAgent = new FakeAgentKind("conv-verifier-1");

    await ext.spawnWorker({
      boardId: "board-1",
      memberName: "impl-1",
      roleId: "implementer",
      conversationId: "conv-impl-1",
      agent: implAgent,
    });
    await ext.spawnWorker({
      boardId: "board-1",
      memberName: "verifier",
      roleId: "verifier",
      conversationId: "conv-verifier-1",
      agent: verifierAgent,
    });

    const implPrompt = new FakePromptBuilder("conv-impl-1");
    const verifierPrompt = new FakePromptBuilder("conv-verifier-1");
    const unrelatedPrompt = new FakePromptBuilder("conv-unrelated");

    assert.equal(ext.injectRolePrompt(implPrompt), true);
    assert.equal(ext.injectRolePrompt(verifierPrompt), true);
    assert.equal(ext.injectRolePrompt(unrelatedPrompt), false);

    const implSection = implPrompt.getSection(ROLE_PROMPT_SECTION_ID) ?? "";
    const verifierSection = verifierPrompt.getSection(ROLE_PROMPT_SECTION_ID) ?? "";

    assert.match(implSection, /ONLY_FOR_IMPLEMENTER/);
    assert.match(implSection, /@impl-1/);
    assert.doesNotMatch(implSection, /ONLY_FOR_VERIFIER/);
    assert.doesNotMatch(implSection, /@verifier/);

    assert.match(verifierSection, /ONLY_FOR_VERIFIER/);
    assert.match(verifierSection, /@verifier/);
    assert.doesNotMatch(verifierSection, /ONLY_FOR_IMPLEMENTER/);
    assert.doesNotMatch(verifierSection, /@impl-1/);

    assert.equal(unrelatedPrompt.sections.size, 0);

    // Mismatched prompt conversationId fails closed during beforeTurn.
    await assert.rejects(
      () =>
        ext.beforeTurn({
          conversationId: "conv-impl-1",
          prompt: verifierPrompt,
        }),
      (err: unknown) =>
        err instanceof WorkerExtensionError && err.code === "CONVERSATION_MISMATCH",
    );
  });

  it("enforces deny-by-default tool allowlists via AgentKind.setTools", async () => {
    const store = new SwarmStore();
    const verifierRole = makeRole({
      roleId: "verifier",
      title: "Verifier",
      tools: ["read_file", "run_tests", "read_file", "missing_tool"],
      workspaceMode: "inherit",
    });
    store.putRole(verifierRole);
    store.createBoard({ boardId: "board-tools" });

    const ext = new SwarmWorkerExtension({ store });
    const agent = new FakeAgentKind("conv-verifier");

    await ext.spawnWorker({
      boardId: "board-tools",
      memberName: "verifier",
      roleId: "verifier",
      conversationId: "conv-verifier",
      agent,
      availableTools: ["read_file", "edit_file", "run_tests", "send"],
    });

    // Deduplicated intersection of role.tools and availableTools.
    assert.deepEqual(agent.currentTools, ["read_file", "run_tests"]);
    assert.equal(ext.checkToolAccess("conv-verifier", "read_file").allowed, true);
    assert.equal(ext.checkToolAccess("conv-verifier", "run_tests").allowed, true);

    // Deny-by-default for unlisted tools (including edit_file and direct DM send).
    const editDecision = ext.checkToolAccess("conv-verifier", "edit_file");
    assert.equal(editDecision.allowed, false);
    const sendDecision = ext.checkToolAccess("conv-verifier", "send");
    assert.equal(sendDecision.allowed, false);

    assert.throws(
      () => ext.assertToolAllowed("conv-verifier", "edit_file"),
      (err: unknown) =>
        err instanceof WorkerExtensionError && err.code === "TOOL_NOT_ALLOWED",
    );

    // Unbound conversations fail closed.
    assert.equal(ext.checkToolAccess("conv-unknown", "read_file").allowed, false);
  });

  it("enforces pre-turn pause budget hook with default 200000 cap and kind=budget alert", async () => {
    let now = 1700000100000;
    const store = new SwarmStore({ now: () => now });
    const role = makeRole({
      roleId: "implementer",
      budget: {
        allowedProviders: ["anvil"],
        maxTokens: 0, // falls back to policy.defaultMaxTokens (200000)
        onLimit: "pause",
      },
    });
    store.putRole(role);
    store.createBoard({ boardId: "board-pause" });

    const ext = createSwarmWorkerExtension({ store });
    const agent = new FakeAgentKind("conv-impl");
    await ext.spawnWorker({
      boardId: "board-pause",
      memberName: "impl-1",
      roleId: "implementer",
      conversationId: "conv-impl",
      agent,
    });

    // Below 200000 limit: turn allowed.
    const prompt1 = new FakePromptBuilder("conv-impl");
    const firstTurn = await ext.beforeTurn({
      conversationId: "conv-impl",
      prompt: prompt1,
      deltaTokens: 150000,
    });
    assert.equal(firstTurn.allowed, true);
    assert.equal(firstTurn.effectiveLimit, 200000);
    assert.equal(firstTurn.promptInjected, true);
    assert.equal(firstTurn.alertPost, null);

    // Crossing 200000 limit: turn blocked, member paused, kind="budget" alert posted.
    now += 1000;
    const prompt2 = new FakePromptBuilder("conv-impl");
    const blockedTurn = await ext.beforeTurn({
      conversationId: "conv-impl",
      prompt: prompt2,
      deltaTokens: 50000,
    });
    assert.equal(blockedTurn.allowed, false);
    assert.equal(blockedTurn.blockedReason, "budget_pause");
    assert.equal(blockedTurn.effectiveLimit, 200000);
    assert.equal(blockedTurn.member?.paused, true);
    assert.equal(blockedTurn.member?.tokensUsed, 200000);
    assert.equal(blockedTurn.alertPost?.kind, "budget");
    assert.ok(blockedTurn.alertPost?.mentions.includes("coordinator"));

    // Subsequent pre-turn call remains blocked as paused without duplicating alert.
    const repeatTurn = await ext.beforeTurn({
      conversationId: "conv-impl",
      deltaTokens: 1000,
    });
    assert.equal(repeatTurn.allowed, false);
    assert.equal(repeatTurn.blockedReason, "paused");
    assert.equal(repeatTurn.alertPost, null);
    assert.equal(
      store.getPosts("board-pause").filter((p) => p.kind === "budget").length,
      1,
    );
  });

  it("enforces pre-turn fallback-local budget hook switching AgentKind.setModel to policy.defaultModel", async () => {
    const store = new SwarmStore({
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil", "cloud"],
        meteredProviders: ["cloud"],
        requireOptInForMetered: true,
        maxWorkers: 4,
        defaultOnLimit: "fallback-local",
        defaultMaxTokens: 200000,
      },
    });
    const role = makeRole({
      roleId: "implementer",
      model: "cloud/frontier-1",
      budget: {
        allowedProviders: ["anvil", "cloud"],
        maxTokens: 5000,
        onLimit: "fallback-local",
      },
    });
    store.putRole(role);
    store.createBoard({ boardId: "board-fallback" });

    const ext = createSwarmWorkerExtension({ store });
    const agent = new FakeAgentKind("conv-fb");
    await ext.spawnWorker({
      boardId: "board-fallback",
      memberName: "impl-fb",
      roleId: "implementer",
      conversationId: "conv-fb",
      agent,
      meteredOptIn: true,
    });
    assert.equal(agent.currentModel, "cloud/frontier-1");

    const prompt = new FakePromptBuilder("conv-fb");
    const turn = await ext.beforeTurn({
      conversationId: "conv-fb",
      prompt,
      deltaTokens: 5000,
    });

    assert.equal(turn.allowed, true);
    assert.equal(turn.fallbackApplied, true);
    assert.equal(turn.model, "anvil/llm.primary");
    assert.equal(agent.currentModel, "anvil/llm.primary");
    assert.equal(turn.member?.fallbackActive, true);
    assert.equal(turn.member?.paused, false);
    assert.equal(turn.alertPost?.kind, "budget");
    assert.ok(turn.alertPost?.mentions.includes("coordinator"));
  });
});

describe("worktree.ts — real git worktrees (inherit/branch/share), path safety, and fail-closed removal", () => {
  it("supports inherit, branch, and share worktrees in a real git repository", () => {
    const env = createTempGitRepo();
    try {
      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "main",
      });

      // 1. inherit mode uses repoRoot directly and removeWorktree is a safe no-op.
      const inherited = mgr.createWorktree({
        mode: "inherit",
        boardId: "board-1",
        memberName: "verifier",
      });
      assert.equal(inherited.mode, "inherit");
      assert.equal(inherited.path, env.repoRoot);
      assert.equal(inherited.managed, false);
      assert.equal(inherited.branch, "main");

      const inheritRemoval = mgr.removeWorktree({
        worktreePath: inherited.path,
        mode: "inherit",
      });
      assert.equal(inheritRemoval.removed, false);
      assert.equal(inheritRemoval.reason, "inherit");
      assert.equal(existsSync(env.repoRoot), true);

      // 2. branch mode creates an isolated worktree on a dedicated branch.
      const branched = mgr.createWorktree({
        mode: "branch",
        boardId: "board-1",
        memberName: "impl-1",
      });
      assert.equal(branched.mode, "branch");
      assert.equal(branched.managed, true);
      assert.equal(branched.branch, "swarm/board-1/impl-1");
      assert.notEqual(branched.path, env.repoRoot);
      assert.equal(existsSync(join(branched.path, "README.md")), true);

      // 3. share mode creates an isolated detached-HEAD working copy.
      const shared = mgr.createWorktree({
        mode: "share",
        boardId: "board-1",
        memberName: "impl-share",
      });
      assert.equal(shared.mode, "share");
      assert.equal(shared.managed, true);
      assert.equal(shared.branch, null);
      assert.notEqual(shared.path, env.repoRoot);
      assert.notEqual(shared.path, branched.path);
      assert.equal(existsSync(join(shared.path, "README.md")), true);

      // Clean branch & share worktrees remove cleanly without force.
      const removedBranch = mgr.removeWorktree({ worktreePath: branched.path });
      assert.equal(removedBranch.removed, true);
      assert.equal(removedBranch.branchDeleted, true);
      assert.equal(existsSync(branched.path), false);

      const removedShare = mgr.removeWorktree({ worktreePath: shared.path });
      assert.equal(removedShare.removed, true);
      assert.equal(removedShare.branchDeleted, false);
      assert.equal(existsSync(shared.path), false);
    } finally {
      env.cleanup();
    }
  });

  it("rejects path traversal, symlink escapes, unsafe refs, and direct repoRoot removal", () => {
    const env = createTempGitRepo();
    try {
      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "main",
      });

      // Traversal in identifiers or paths.
      assert.throws(
        () =>
          mgr.createWorktree({
            mode: "branch",
            boardId: "../escape",
            memberName: "impl-1",
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "INVALID_IDENTIFIER",
      );

      assert.throws(
        () => mgr.validateManagedPath(`${env.worktreesDir}/../repo`),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "INVALID_PATH",
      );

      assert.throws(
        () => mgr.validateManagedPath(join(env.rootDir, "outside")),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "PATH_OUTSIDE_BASE",
      );

      // Unsafe git ref starting with "-".
      assert.throws(
        () =>
          mgr.createWorktree({
            mode: "branch",
            boardId: "board-1",
            memberName: "impl-1",
            branchName: "--orphan-evil",
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "INVALID_REF",
      );

      // Direct removal of repoRoot without inherit mode fails closed.
      assert.throws(
        () => mgr.removeWorktree({ worktreePath: env.repoRoot }),
        (err: unknown) =>
          err instanceof WorktreeError &&
          err.code === "CANNOT_REMOVE_REPO_ROOT",
      );

      // Symlink escape inside worktreesDir fails closed.
      const created = mgr.createWorktree({
        mode: "share",
        boardId: "board-sym",
        memberName: "impl-ok",
      });
      const symlinkPath = join(env.worktreesDir, "board-sym", "evil-link");
      symlinkSync(env.repoRoot, symlinkPath);

      assert.throws(
        () => mgr.validateManagedPath(symlinkPath),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "SYMLINK_ESCAPE",
      );

      mgr.removeWorktree({ worktreePath: created.path });
    } finally {
      env.cleanup();
    }
  });

  it("fails closed on dirty or unmerged worktree removal unless force: true is passed", async () => {
    const env = createTempGitRepo();
    try {
      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "main",
      });

      const store = new SwarmStore();
      store.putRole(makeRole({ roleId: "implementer", workspaceMode: "branch" }));
      store.createBoard({ boardId: "board-guard" });
      const ext = createSwarmWorkerExtension({ store, worktreeManager: mgr });

      const agent = new FakeAgentKind("conv-guard");
      const { binding } = await ext.spawnWorker({
        boardId: "board-guard",
        memberName: "impl-guard",
        roleId: "implementer",
        conversationId: "conv-guard",
        agent,
      });
      assert.ok(binding.worktree !== null);
      const wtPath = binding.worktree.path;

      // 1. Dirty uncommitted file -> fail closed with DIRTY_WORKTREE.
      writeFileSync(join(wtPath, "draft.txt"), "uncommitted change\n", "utf8");
      assert.throws(
        () =>
          ext.retireWorker({
            conversationId: "conv-guard",
            removeWorktree: true,
            archiveMember: true,
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "DIRTY_WORKTREE",
      );
      // Worker remains bound when removal fails closed.
      assert.ok(ext.getWorker("conv-guard") !== undefined);
      assert.equal(existsSync(wtPath), true);

      // 2. Commit the file (now clean, but unmerged) -> fail closed with UNMERGED_COMMITS.
      runGit(wtPath, ["add", "draft.txt"]);
      runGit(wtPath, ["commit", "-m", "unmerged feature commit"]);

      assert.throws(
        () =>
          ext.retireWorker({
            conversationId: "conv-guard",
            removeWorktree: true,
            archiveMember: true,
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "UNMERGED_COMMITS",
      );
      assert.ok(ext.getWorker("conv-guard") !== undefined);
      assert.equal(existsSync(wtPath), true);

      // 3. Explicit force: true overrides fail-closed guard and cleans up.
      const forced = ext.retireWorker({
        conversationId: "conv-guard",
        removeWorktree: true,
        archiveMember: true,
        force: true,
      });
      assert.equal(forced.unbound, true);
      assert.equal(forced.member?.archived, true);
      assert.equal(forced.worktreeRemoval?.removed, true);
      assert.equal(forced.worktreeRemoval?.forced, true);
      assert.equal(forced.worktreeRemoval?.branchDeleted, true);
      assert.equal(existsSync(wtPath), false);

      // 4. Detached share worktree with unmerged commit also fails closed until force: true.
      const shareWt = mgr.createWorktree({
        mode: "share",
        boardId: "board-guard",
        memberName: "impl-share-unmerged",
      });
      writeFileSync(join(shareWt.path, "scratch.txt"), "detached commit\n", "utf8");
      runGit(shareWt.path, ["add", "scratch.txt"]);
      runGit(shareWt.path, ["commit", "-m", "detached unmerged commit"]);

      assert.throws(
        () => mgr.removeWorktree({ worktreePath: shareWt.path }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "UNMERGED_COMMITS",
      );

      const forcedShare = mgr.removeWorktree({
        worktreePath: shareWt.path,
        force: true,
      });
      assert.equal(forcedShare.removed, true);
      assert.equal(forcedShare.forced, true);
      assert.equal(existsSync(shareWt.path), false);

      // 5. Once a branch commit is merged into main, removeWorktree succeeds without force.
      const mergedWt = mgr.createWorktree({
        mode: "branch",
        boardId: "board-guard",
        memberName: "impl-merged",
      });
      writeFileSync(join(mergedWt.path, "merged.txt"), "merged feature\n", "utf8");
      runGit(mergedWt.path, ["add", "merged.txt"]);
      runGit(mergedWt.path, ["commit", "-m", "feature to merge"]);
      runGit(env.repoRoot, ["merge", "--ff-only", mergedWt.branch!]);

      const mergedRemoval = mgr.removeWorktree({ worktreePath: mergedWt.path });
      assert.equal(mergedRemoval.removed, true);
      assert.equal(mergedRemoval.forced, false);
      assert.equal(mergedRemoval.branchDeleted, true);
      assert.equal(existsSync(mergedWt.path), false);
    } finally {
      env.cleanup();
    }
  });

  it("F-001..F-003 regressions: concurrent spawnWorker reservation, non-HEAD baseRef branch deletion, and symlink worktreesDir rejection", async () => {
    // F-001: Concurrent spawnWorker calls for the same conversationId fail closed.
    const store = new SwarmStore();
    store.putRole(makeRole({ roleId: "implementer", workspaceMode: "inherit" }));
    store.createBoard({ boardId: "board-race" });
    const ext = createSwarmWorkerExtension({ store });

    let releaseTools!: () => void;
    const toolsGate = new Promise<void>((resolve) => {
      releaseTools = resolve;
    });
    const slowAgent: AgentKindHandle = {
      conversationId: "conv-race",
      async setTools() {
        await toolsGate;
      },
      setModel() {},
    };
    const rivalAgent = new FakeAgentKind("conv-race");

    const firstSpawn = ext.spawnWorker({
      boardId: "board-race",
      memberName: "impl-1",
      roleId: "implementer",
      conversationId: "conv-race",
      agent: slowAgent,
    });

    await assert.rejects(
      () =>
        ext.spawnWorker({
          boardId: "board-race",
          memberName: "impl-2",
          roleId: "implementer",
          conversationId: "conv-race",
          agent: rivalAgent,
        }),
      (err: unknown) =>
        err instanceof WorkerExtensionError && err.code === "WORKER_ALREADY_BOUND",
    );

    releaseTools();
    const spawned = await firstSpawn;
    assert.equal(spawned.member.name, "impl-1");
    assert.equal(store.listMembers("board-race").length, 1);

    // F-002: Branch merged into non-HEAD baseRef deletes cleanly without force.
    const env = createTempGitRepo();
    try {
      // Create a separate `release` branch ahead of `main`, while repoRoot HEAD stays on `main`.
      runGit(env.repoRoot, ["checkout", "-b", "release"]);
      writeFileSync(join(env.repoRoot, "release.txt"), "release base\n", "utf8");
      runGit(env.repoRoot, ["add", "release.txt"]);
      runGit(env.repoRoot, ["commit", "-m", "release base"]);
      runGit(env.repoRoot, ["checkout", "main"]);

      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "release",
      });
      const wt = mgr.createWorktree({
        mode: "branch",
        boardId: "board-rel",
        memberName: "impl-rel",
        baseRef: "release",
      });
      writeFileSync(join(wt.path, "patch.txt"), "hotfix\n", "utf8");
      runGit(wt.path, ["add", "patch.txt"]);
      runGit(wt.path, ["commit", "-m", "hotfix for release"]);

      // Fast-forward `release` ref to include wt's commit without switching repoRoot HEAD off `main`.
      const wtHead = runGit(wt.path, ["rev-parse", "HEAD"]).trim();
      runGit(env.repoRoot, ["update-ref", "refs/heads/release", wtHead]);

      const removal = mgr.removeWorktree({
        worktreePath: wt.path,
        baseRef: "release",
      });
      assert.equal(removal.removed, true);
      assert.equal(removal.branchDeleted, true);
      assert.equal(removal.forced, false);
      assert.equal(existsSync(wt.path), false);

      // F-003: Pre-existing symlink and dangling symlink worktreesDir fail closed with SYMLINK_ESCAPE.
      const existingSymWtDir = join(env.rootDir, "sym-worktrees");
      symlinkSync(env.repoRoot, existingSymWtDir);
      assert.throws(
        () =>
          new WorktreeManager({
            repoRoot: env.repoRoot,
            worktreesDir: existingSymWtDir,
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "SYMLINK_ESCAPE",
      );

      const danglingSymWtDir = join(env.rootDir, "dangling-worktrees");
      symlinkSync(join(env.rootDir, "nonexistent-target"), danglingSymWtDir);
      assert.throws(
        () =>
          new WorktreeManager({
            repoRoot: env.repoRoot,
            worktreesDir: danglingSymWtDir,
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "SYMLINK_ESCAPE",
      );

      // Symlink created after construction before createWorktree also fails closed.
      const lateSymWtDir = join(env.rootDir, "late-sym-worktrees");
      const lateMgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: lateSymWtDir,
        defaultBaseRef: "main",
      });
      symlinkSync(join(env.rootDir, "missing-late-target"), lateSymWtDir);
      assert.throws(
        () =>
          lateMgr.createWorktree({
            mode: "share",
            boardId: "board-late",
            memberName: "impl-late",
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "SYMLINK_ESCAPE",
      );
    } finally {
      env.cleanup();
    }
  });
});
