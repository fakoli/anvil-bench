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
import { RoleInheritanceRegistry, RoleOverrideError } from "./roles.ts";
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
import {
  WorktreeError,
  WorktreeManager,
  slugifyBoardId,
} from "./worktree.ts";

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
    tools: ["read", "edit", "bash"],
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
      tools: ["read", "edit", "bash"],
    });
    const verifierRole = makeRole({
      roleId: "verifier",
      title: "Verifier",
      instructions: "ONLY_FOR_VERIFIER: inspect diffs read-only and verify proofs.",
      tools: ["read", "test_runner"],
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
      tools: ["read_file", "run_tests", "read", "missing_tool"],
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
      availableTools: ["read", "edit", "test_runner", "send"],
    });

    // Deduplicated canonical intersection of role.tools and availableTools.
    assert.deepEqual(agent.currentTools, ["read", "test_runner"]);
    assert.equal(ext.checkToolAccess("conv-verifier", "read").allowed, true);
    assert.equal(ext.checkToolAccess("conv-verifier", "read_file").allowed, true);
    assert.equal(ext.checkToolAccess("conv-verifier", "test_runner").allowed, true);
    assert.equal(ext.checkToolAccess("conv-verifier", "run_tests").allowed, true);

    // Deny-by-default for unlisted tools (including edit/edit_file and direct DM send).
    const editDecision = ext.checkToolAccess("conv-verifier", "edit");
    assert.equal(editDecision.allowed, false);
    const editAliasDecision = ext.checkToolAccess("conv-verifier", "edit_file");
    assert.equal(editAliasDecision.allowed, false);
    const sendDecision = ext.checkToolAccess("conv-verifier", "send");
    assert.equal(sendDecision.allowed, false);

    assert.throws(
      () => ext.assertToolAllowed("conv-verifier", "edit"),
      (err: unknown) =>
        err instanceof WorkerExtensionError && err.code === "TOOL_NOT_ALLOWED",
    );

    // Unbound conversations fail closed.
    assert.equal(ext.checkToolAccess("conv-unknown", "read").allowed, false);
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
    await ext.afterTurn({ conversationId: "conv-impl", deltaTokens: 0 });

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

describe("T802 — model sync, FIFO turn lock, RoleInheritanceRegistry, archived cleanup, and WorktreeManager edge cases", () => {
  it("syncs operator setMemberModel changes to AgentKind immediately and before every turn (non-fallback)", async () => {
    const store = new SwarmStore({
      policy: {
        defaultModel: "anvil/llm.primary",
        allowedProviders: ["anvil"],
        meteredProviders: [],
        requireOptInForMetered: true,
        maxWorkers: 4,
        defaultOnLimit: "pause",
        defaultMaxTokens: 200000,
      },
    });
    store.putRole(makeRole({ roleId: "implementer", workspaceMode: "inherit" }));
    store.createBoard({ boardId: "board-model-sync" });

    const ext = createSwarmWorkerExtension({ store });
    const agent = new FakeAgentKind("conv-model");
    await ext.spawnWorker({
      boardId: "board-model-sync",
      memberName: "impl-1",
      roleId: "implementer",
      conversationId: "conv-model",
      agent,
    });
    assert.equal(agent.getModel(), "anvil/llm.primary");

    // Operator switches model (non-fallback): subscription updates agent immediately.
    store.setMemberModel({
      boardId: "board-model-sync",
      memberName: "impl-1",
      model: "anvil/llm.fast",
    });
    assert.equal(agent.getModel(), "anvil/llm.fast");

    // Even if agent model drifted externally, beforeTurn always calls setModel(targetModel).
    agent.currentModel = "anvil/llm.stale";
    const turn = await ext.beforeTurn({
      conversationId: "conv-model",
      deltaTokens: 100,
    });
    assert.equal(turn.allowed, true);
    assert.equal(turn.fallbackApplied, false);
    assert.equal(turn.model, "anvil/llm.fast");
    assert.equal(agent.getModel(), "anvil/llm.fast");
    await ext.afterTurn({ conversationId: "conv-model", deltaTokens: 100 });

    // Switching model back to null defers to policy.defaultModel.
    store.setMemberModel({
      boardId: "board-model-sync",
      memberName: "impl-1",
      model: null,
    });
    assert.equal(agent.getModel(), "anvil/llm.primary");
    ext.dispose();
  });

  it("serializes concurrent @mention wakeups in FIFO order without budget overshoot and releases cleanly on error", async () => {
    const store = new SwarmStore();
    store.putRole(
      makeRole({
        roleId: "implementer",
        workspaceMode: "inherit",
        budget: {
          allowedProviders: ["anvil"],
          maxTokens: 10000,
          onLimit: "pause",
        },
      }),
    );
    store.createBoard({ boardId: "board-lock" });

    const ext = createSwarmWorkerExtension({ store });
    const agent = new FakeAgentKind("conv-lock");
    await ext.spawnWorker({
      boardId: "board-lock",
      memberName: "impl-1",
      roleId: "implementer",
      conversationId: "conv-lock",
      agent,
    });

    const events: string[] = [];
    let releaseTurn1Body!: () => void;
    const turn1Gate = new Promise<void>((resolve) => {
      releaseTurn1Body = resolve;
    });

    // Launch two concurrent wakeups targeting the same conversationId.
    const wakeup1 = (async () => {
      const pre = await ext.beforeTurn({ conversationId: "conv-lock" });
      events.push(`w1:before:${pre.allowed}`);
      assert.equal(pre.allowed, true);
      await turn1Gate;
      await ext.afterTurn({ conversationId: "conv-lock", deltaTokens: 10000 });
      events.push("w1:after");
      // Calling releaseTurn() after afterTurn must be a safe no-op.
      pre.releaseTurn?.();
      return pre;
    })();

    const wakeup2 = (async () => {
      const pre = await ext.beforeTurn({ conversationId: "conv-lock" });
      events.push(`w2:before:${pre.allowed}:${pre.blockedReason ?? "ok"}`);
      return pre;
    })();

    // Yield microtasks so wakeup2 is definitely queued behind wakeup1.
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(events, ["w1:before:true"]);

    releaseTurn1Body();
    const [res1, res2] = await Promise.all([wakeup1, wakeup2]);
    assert.equal(res1.allowed, true);
    assert.equal(res2.allowed, false);
    assert.equal(res2.blockedReason, "paused");
    assert.equal(store.getMember("board-lock", "impl-1")?.tokensUsed, 10000);
    assert.deepEqual(events, [
      "w1:before:true",
      "w1:after",
      "w2:before:false:paused",
    ]);

    // Error release path: unpause, raise budget, abort turn 3 via releaseTurn(), verify turn 4 proceeds.
    store.updateMemberBudget({
      boardId: "board-lock",
      memberName: "impl-1",
      budget: { maxTokens: 50000 },
    });
    store.resumeMember({ boardId: "board-lock", memberName: "impl-1" });

    const pre3 = await ext.beforeTurn({ conversationId: "conv-lock" });
    assert.equal(pre3.allowed, true);
    const turn4Promise = ext.beforeTurn({ conversationId: "conv-lock" });
    pre3.releaseTurn?.();
    const pre4 = await turn4Promise;
    assert.equal(pre4.allowed, true);
    await ext.afterTurn({ conversationId: "conv-lock", deltaTokens: 500 });
    assert.equal(store.getMember("board-lock", "impl-1")?.tokensUsed, 10500);
  });

  it("wires RoleInheritanceRegistry into SwarmWorkerExtension and cleans up archived member worktrees", async () => {
    const env = createTempGitRepo();
    try {
      const store = new SwarmStore();
      const registry = new RoleInheritanceRegistry(store);
      const { boardId } = registry.ensurePrdBoard({
        projectId: "proj:demo",
        prdId: "PRD-t802",
      });
      assert.ok(boardId);

      registry.setProjectOverride("implementer", {
        budget: { maxTokens: 75000 },
      });
      registry.setSwarmOverride(boardId, "implementer", {
        model: "anvil/llm.fast",
      });

      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "main",
      });
      const cleanupErrors: unknown[] = [];
      const ext = createSwarmWorkerExtension({
        store,
        worktreeManager: mgr,
        roleRegistry: registry,
        onWorktreeCleanupError: (err) => cleanupErrors.push(err),
      });

      // Read-only standing role cannot be escalated to branch mode when roleRegistry is wired.
      const prdAgent = new FakeAgentKind("conv-prd-bad");
      await assert.rejects(
        () =>
          ext.spawnWorker({
            boardId,
            memberName: "prd-lead-bad",
            roleId: "prd-lead",
            conversationId: "conv-prd-bad",
            agent: prdAgent,
            workspaceMode: "branch",
          }),
        (err: unknown) =>
          err instanceof RoleOverrideError &&
          err.code === "READ_ONLY_WORKSPACE_ESCALATION",
      );

      // Implementer inherits project + swarm overrides cleanly.
      const implAgent = new FakeAgentKind("conv-impl-reg");
      const { binding, member } = await ext.spawnWorker({
        boardId,
        memberName: "impl-1",
        roleId: "implementer",
        conversationId: "conv-impl-reg",
        agent: implAgent,
      });
      assert.equal(member.model, "anvil/llm.fast");
      assert.equal(implAgent.getModel(), "anvil/llm.fast");
      assert.equal(member.budget.maxTokens, 75000);
      assert.equal(ext.checkToolAccess("conv-impl-reg", "read").allowed, true);
      assert.equal(ext.checkToolAccess("conv-impl-reg", "read_file").allowed, true);
      assert.ok(binding.worktree !== null);
      const wtPath = binding.worktree.path;
      const branchName = binding.worktree.branch!;
      assert.equal(existsSync(wtPath), true);

      // Archiving member directly via SwarmStore automatically removes clean managed worktree + branch.
      store.archiveMember({ boardId, memberName: "impl-1" });
      assert.equal(existsSync(wtPath), false);
      const branchesAfterArchive = runGit(env.repoRoot, ["branch", "--list", branchName]).trim();
      assert.equal(branchesAfterArchive, "");
      assert.equal(cleanupErrors.length, 0);

      // Archiving a member with a dirty worktree fails closed and preserves files.
      const dirtyAgent = new FakeAgentKind("conv-impl-dirty");
      const dirtySpawn = await ext.spawnWorker({
        boardId,
        memberName: "impl-2",
        roleId: "implementer",
        conversationId: "conv-impl-dirty",
        agent: dirtyAgent,
      });
      const dirtyWtPath = dirtySpawn.binding.worktree!.path;
      writeFileSync(join(dirtyWtPath, "wip.txt"), "unsaved\n", "utf8");
      store.archiveMember({ boardId, memberName: "impl-2" });
      assert.equal(existsSync(dirtyWtPath), true);
      assert.equal(cleanupErrors.length, 1);
      assert.ok(
        cleanupErrors[0] instanceof WorktreeError &&
          cleanupErrors[0].code === "DIRTY_WORKTREE",
      );

      // Force retirement cleans up the dirty worktree.
      const retired = ext.retireWorker({
        conversationId: "conv-impl-dirty",
        removeWorktree: true,
        force: true,
      });
      assert.equal(retired.worktreeRemoval?.removed, true);
      assert.equal(existsSync(dirtyWtPath), false);
      ext.dispose();
    } finally {
      env.cleanup();
    }
  });

  it("supports unborn HEAD in inherit mode (headSha: null) and rejects branch/share with UNBORN_HEAD", () => {
    const rootDir = realpathSync(mkdtempSync(join(tmpdir(), "anvil-unborn-")));
    try {
      const repoRoot = join(rootDir, "empty-repo");
      const worktreesDir = join(rootDir, "worktrees");
      runGit(rootDir, ["init", "-b", "main", repoRoot]);

      const mgr = new WorktreeManager({
        repoRoot,
        worktreesDir,
        defaultBaseRef: "HEAD",
      });

      const inherited = mgr.createWorktree({
        mode: "inherit",
        boardId: "board-empty",
        memberName: "prd-lead",
      });
      assert.equal(inherited.mode, "inherit");
      assert.equal(inherited.managed, false);
      assert.equal(inherited.path, realpathSync(repoRoot));
      assert.equal(inherited.branch, "main");
      assert.equal(inherited.headSha, null);

      assert.throws(
        () =>
          mgr.createWorktree({
            mode: "branch",
            boardId: "board-empty",
            memberName: "impl-1",
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "UNBORN_HEAD",
      );

      assert.throws(
        () =>
          mgr.createWorktree({
            mode: "share",
            boardId: "board-empty",
            memberName: "impl-2",
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "UNBORN_HEAD",
      );
    } finally {
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  it("slugs long and colon-containing boardIds deterministically and cleans up detached/external worktrees with prune", () => {
    const env = createTempGitRepo();
    try {
      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "main",
      });

      const colonBoardId = "prd:project-alpha:PRD-bench-state-swarm-live";
      const longBoardId1 = `${"b".repeat(80)}-one`;
      const longBoardId2 = `${"b".repeat(80)}-two`;

      const slugColon = slugifyBoardId(colonBoardId);
      const slugLong1 = slugifyBoardId(longBoardId1);
      const slugLong2 = slugifyBoardId(longBoardId2);

      assert.ok(slugColon.length <= 64);
      assert.equal(slugColon.includes(":"), false);
      assert.ok(slugLong1.length <= 64);
      assert.ok(slugLong2.length <= 64);
      assert.notEqual(slugLong1, slugLong2);
      assert.notEqual(slugifyBoardId("a:b"), slugifyBoardId("a-b"));

      // 1. Colon-containing boardId works end-to-end in branch mode, even after detaching HEAD.
      const detachedWt = mgr.createWorktree({
        mode: "branch",
        boardId: colonBoardId,
        memberName: "impl-detached",
      });
      assert.ok(detachedWt.branch !== null);
      assert.equal(detachedWt.branch.includes(":"), false);

      // Detach HEAD inside the branch worktree.
      runGit(detachedWt.path, ["checkout", "--detach", "HEAD"]);
      assert.equal(mgr.inspectWorktree(detachedWt.path).branch, null);

      const detachedRemoval = mgr.removeWorktree({
        worktreePath: detachedWt.path,
      });
      assert.equal(detachedRemoval.removed, true);
      assert.equal(detachedRemoval.branch, detachedWt.branch);
      assert.equal(detachedRemoval.branchDeleted, true);
      assert.equal(existsSync(detachedWt.path), false);
      assert.equal(
        runGit(env.repoRoot, ["branch", "--list", detachedWt.branch]).trim(),
        "",
      );

      // 2. Long boardId whose worktree directory was removed externally (`rm -rf`) prunes cleanly and deletes tracked branch.
      const extRemovedWt = mgr.createWorktree({
        mode: "branch",
        boardId: longBoardId1,
        memberName: "impl-ext",
      });
      assert.ok(extRemovedWt.branch !== null);
      rmSync(extRemovedWt.path, { recursive: true, force: true });

      const extRemoval = mgr.removeWorktree({
        worktreePath: extRemovedWt.path,
      });
      assert.equal(extRemoval.removed, true);
      assert.equal(extRemoval.branch, extRemovedWt.branch);
      assert.equal(extRemoval.branchDeleted, true);
      assert.equal(
        runGit(env.repoRoot, ["branch", "--list", extRemovedWt.branch]).trim(),
        "",
      );
      assert.equal(
        mgr.listWorktrees().some((wt) => wt.path === extRemovedWt.path),
        false,
      );
    } finally {
      env.cleanup();
    }
  });

  it("R1-F1..F3 regressions: token-bound afterTurn under 3 waiters, unregistered missing path branchName rejection, and policy.updated defaultModel sync", async () => {
    // F1: pre.releaseTurn() + afterTurn(turnToken), duplicate afterTurn(turnToken),
    // and CONVERSATION_MISMATCH / WORKER_NOT_BOUND errors never unlock another waiter.
    const store = new SwarmStore();
    store.putRole(makeRole({ roleId: "implementer", workspaceMode: "inherit" }));
    store.createBoard({ boardId: "board-r1-f1" });
    const ext = createSwarmWorkerExtension({ store });
    const agent = new FakeAgentKind("conv-r1-f1");
    await ext.spawnWorker({
      boardId: "board-r1-f1",
      memberName: "impl-1",
      roleId: "implementer",
      conversationId: "conv-r1-f1",
      agent,
    });

    const pre1 = await ext.beforeTurn({ conversationId: "conv-r1-f1" });
    assert.equal(pre1.allowed, true);
    assert.equal(typeof pre1.turnToken, "number");

    let w2Acquired = false;
    let w3Acquired = false;
    const w2Promise = ext.beforeTurn({ conversationId: "conv-r1-f1" }).then((res) => {
      w2Acquired = true;
      return res;
    });
    const w3Promise = ext.beforeTurn({ conversationId: "conv-r1-f1" }).then((res) => {
      w3Acquired = true;
      return res;
    });

    // Turn 1 releases via pre1.releaseTurn(), handing the lock to Turn 2.
    pre1.releaseTurn?.();
    const pre2 = await w2Promise;
    assert.equal(w2Acquired, true);
    assert.equal(w3Acquired, false);

    // Late afterTurn with pre1's already-released turnToken MUST NOT unlock Turn 2 for Turn 3.
    await ext.afterTurn({
      conversationId: "conv-r1-f1",
      deltaTokens: 10,
      turnToken: pre1.turnToken,
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(w3Acquired, false);

    // CONVERSATION_MISMATCH and WORKER_NOT_BOUND errors MUST NOT unlock Turn 2 for Turn 3.
    const wrongAgent = new FakeAgentKind("conv-other");
    await assert.rejects(
      () =>
        ext.afterTurn({
          conversationId: "conv-r1-f1",
          deltaTokens: 0,
          agent: wrongAgent,
        }),
      (err: unknown) =>
        err instanceof WorkerExtensionError && err.code === "CONVERSATION_MISMATCH",
    );
    await assert.rejects(
      () =>
        ext.afterTurn({
          conversationId: "conv-unbound",
          deltaTokens: 0,
        }),
      (err: unknown) =>
        err instanceof WorkerExtensionError && err.code === "WORKER_NOT_BOUND",
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(w3Acquired, false);

    // Turn 2 finishes and hands lock to Turn 3; duplicate afterTurn with pre2.turnToken MUST NOT unlock Turn 3.
    await ext.afterTurn({
      conversationId: "conv-r1-f1",
      deltaTokens: 20,
      turnToken: pre2.turnToken,
    });
    const pre3 = await w3Promise;
    assert.equal(w3Acquired, true);

    let w4Acquired = false;
    const w4Promise = ext.beforeTurn({ conversationId: "conv-r1-f1" }).then((res) => {
      w4Acquired = true;
      return res;
    });
    await ext.afterTurn({
      conversationId: "conv-r1-f1",
      deltaTokens: 0,
      turnToken: pre2.turnToken,
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(w4Acquired, false);

    await ext.afterTurn({
      conversationId: "conv-r1-f1",
      deltaTokens: 30,
      turnToken: pre3.turnToken,
    });
    const pre4 = await w4Promise;
    assert.equal(w4Acquired, true);
    pre4.releaseTurn?.();

    // F3: policy.updated syncs agent.setModel(defaultModel) for bound non-archived members with model === null.
    store.setMemberModel({
      boardId: "board-r1-f1",
      memberName: "impl-1",
      model: null,
    });
    assert.equal(agent.getModel(), "anvil/llm.primary");
    store.updatePolicy({ defaultModel: "anvil/llm.fast" });
    assert.equal(agent.getModel(), "anvil/llm.fast");
    ext.dispose();

    // F2: unregistered missing path with caller-supplied branchName fails closed with WORKTREE_NOT_FOUND
    // and never deletes an arbitrary repository branch.
    const env = createTempGitRepo();
    try {
      runGit(env.repoRoot, ["branch", "feature-keep"]);
      const mgr = new WorktreeManager({
        repoRoot: env.repoRoot,
        worktreesDir: env.worktreesDir,
        defaultBaseRef: "main",
      });
      assert.throws(
        () =>
          mgr.removeWorktree({
            worktreePath: join(env.worktreesDir, "unregistered-missing"),
            branchName: "feature-keep",
            deleteBranch: true,
            force: true,
          }),
        (err: unknown) =>
          err instanceof WorktreeError && err.code === "WORKTREE_NOT_FOUND",
      );
      assert.equal(
        runGit(env.repoRoot, ["branch", "--list", "feature-keep"]).trim(),
        "feature-keep",
      );
    } finally {
      env.cleanup();
    }
  });
});
