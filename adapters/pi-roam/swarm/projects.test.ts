import assert from "node:assert/strict";
import { writeFileSync, readFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync } from "node:fs";
import childProcess, { execFileSync } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { basename, join } from "node:path";
import { tmpdir } from "node:os";
import { it } from "node:test";
import { inspectRepository, questionEvidence, requestsReview } from "./repository-review.ts";
import { uploadFile } from "./channel-files.ts";
import { configuredRepositories, createAnvilSwarmPlugin } from "./plugin.ts";
import { git, githubRepository, initWorkspace, projectWorktree, sandboxTest } from "./project-workspace.ts";
import {
  workerName,
  generateText,
  dependencyModules,
  fibonacciPoints,
  scoreTasks,
  splitTasks,
  createProjects,
  parsePlan,
  taskOutline,
  projectDirectory,
  renderPlan,
  workerBrief,
} from "./projects.ts";

const task = {
  title: "Prepare a timeline",
  role: "Editor",
  instruction: "Write shot timings.",
  acceptance: "The timings cover 30 seconds.",
  kind: "text",
  context: "task",
};
const plan = {
  title: "Short film",
  summary: "Plan a short film.",
  goals: ["Produce a storyboard."],
  requirements: ["Use 24 frames per second."],
  waves: [
    [task, { ...task, title: "List assets" }],
    [{ ...task, title: "Review timeline", context: "project" }],
  ],
};

it("derives wave barriers and scopes the brief to the selected task", () => {
  const draft = parsePlan(JSON.stringify(plan));
  const [first, second, third] = draft.tasks;
  assert.deepEqual(second.dependencies, []);
  assert.deepEqual(third.dependencies, ["T001", "T002"]);
  const project = {
    ...draft,
    source: 1,
    digest: "",
    revision: 1,
    markdown: renderPlan(draft),
    status: "draft" as const,
  };
  const brief = workerBrief(project, first, [], 2048);
  assert.ok(brief.includes(project.summary));
  assert.match(brief, /24 frames/);
  assert.doesNotMatch(brief, /List assets/);
  assert.match(
    workerBrief(project, third, [{ ...first, result: "720 frames" }], 8192),
    /List assets[\s\S]*720 frames/,
  );
  assert.throws(() => parsePlan(JSON.stringify({ ...plan, waves: [[{ ...task, kind: "shell" }]] })));
  assert.notEqual(projectDirectory("/tmp", "a/b"), projectDirectory("/tmp", "a-b"));
});

it("mounts only the completed dependency module chain and names imports in the brief", () => {
  const code = { ...task, kind: "python" };
  const draft = parsePlan(JSON.stringify({ ...plan, waves: [[code], [code], [code, code]] }));
  const [source, wrapper, qa, sibling] = draft.tasks;
  source.status = wrapper.status = sibling.status = "done";
  assert.deepEqual(dependencyModules(qa, draft.tasks), ["deliverables/T002.py", "deliverables/T001.py"]);
  assert.match(workerBrief({ ...draft, markdown: "" }, qa, [wrapper], 4096), /T002\.py:/);
  assert.deepEqual(dependencyModules({ ...qa, kind: "javascript" }, draft.tasks), []);
});

const binary = process.env.PATH?.split(":")
  .map((dir) => join(dir, "anvil-rs"))
  .find(existsSync);
it(
  "parses the draft in Anvil, persists it, and refuses Start before owner approval",
  { skip: !binary },
  async () => {
    const root = mkdtempSync(join(tmpdir(), "channel-draft-"));
    const router = async () => Response.json({ choices: [{ message: { content: JSON.stringify(plan) } }] });
    const plugin = createAnvilSwarmPlugin({
      socketPath: join(root, "chat.sock"),
      dbPath: join(root, "board.db"),
      chatFetch: router,
      startStallMonitor: false,
    });
    const open = () =>
      createProjects({ root, binary: binary!, models: ["anvil/llm.primary"] }, plugin.store, router);
    await plugin.start();
    let runtime = open();
    try {
      const { seq } = plugin.store.postMessage({
        boardId: "general",
        from: "coordinator",
        kind: "message",
        body: plan.summary,
      });
      runtime.change("general", { action: "draft", source: seq });
      await new Promise((resolve) => setImmediate(resolve));
      const state = runtime.view("general");
      assert.equal(state.error, undefined);
      assert.equal(state.projects[0].status, "draft");
      assert.equal(state.projects[0].scoring.splitAbove, 5);
      assert.deepEqual(
        state.projects[0].tasks.map((t) => t.status),
        ["proposed", "proposed", "proposed"],
      );
      runtime.stop();
      runtime = open();
      const { source, digest } = runtime.view("general").projects[0];
      assert.throws(() => runtime.change("general", { action: "start", source, digest }), /Approve first/);
      assert.equal(runtime.change("general", { action: "draft", source }).projects.length, 1);
      runtime.stop();
      // Crash between Anvil accepting a replacement draft and the adapter
      // publishing it. Both real revisions stay unapproved throughout.
      const dir = projectDirectory(root, "general");
      const workspace = join(dir, "plan-" + source);
      const file = join(dir, "channel.json");
      const saved = JSON.parse(readFileSync(file, "utf8"));
      const project = saved.projects[0];
      project.tasks[0].score = { complexity: 4, explanation: "large" };
      project.pendingRevision = await splitTasks(project, async () =>
        JSON.stringify([
          { ...task, title: "Opening shots", instruction: "Time the first 15 seconds." },
          { ...task, title: "Closing shots", instruction: "Time the final 15 seconds." },
          task,
        ]),
      );
      const { tasks } = project.pendingRevision;
      assert.deepEqual(
        tasks.map((t: typeof task & { id: string; dependencies: string[] }) => [t.id, t.dependencies]),
        [
          ["T004", []],
          ["T005", []],
          ["T002", []],
          ["T006", ["T004", "T005"]],
          ["T003", ["T006", "T002"]],
        ],
      );
      project.preparing = true;
      writeFileSync(file, JSON.stringify(saved));
      const home = join(workspace, ".state-home");
      mkdirSync(home, { recursive: true });
      const expected = renderPlan({ ...project, tasks });
      writeFileSync(join(home, "revision.md"), expected);
      const parsed = JSON.parse(
        execFileSync(
          binary!,
          [
            "--json",
            "--full",
            "--cwd",
            workspace,
            "prd",
            "parse",
            "--id",
            "PRD-plan-" + source,
            "--file",
            ".state-home/revision.md",
            "--base-revision",
            "1",
            "--base-digest",
            digest,
          ],
          {
            cwd: workspace,
            env: { PATH: "/usr/bin:/bin", HOME: workspace, ANVIL_RS_HOME: home },
            encoding: "utf8",
          },
        ),
      );
      assert.equal(parsed.data.task_count, 5);
      runtime = open();
      const revised = runtime.view("general").projects[0];
      assert.equal(revised.revision, 2, revised.scoringError);
      assert.equal(revised.status, "draft");
      assert.equal(revised.markdown, expected);
      assert.equal(readFileSync(join(workspace, project.draftPath), "utf8"), expected);
      assert.throws(
        () => runtime.change("general", { action: "start", source, digest: revised.digest, revision: 2 }),
        /Approve first/,
      );
    } finally {
      runtime.stop();
      await plugin.stop();
      rmSync(root, { recursive: true, force: true });
    }
  },
);

it("chooses readable names without recycling a previous handle", () => {
  assert.equal(workerName("Production Lead", new Set()), "prod-lead");
  assert.equal(workerName("Storyboard Supervisor", new Set(["storyboard-sup"])), "storyboard-sup-2");
  assert.equal(workerName("Coordinator", new Set()), "worker");
});

it("scores five points at the default cutoff and splits eight or more", async () => {
  assert.deepEqual([1, 2, 3, 4, 5].map(fibonacciPoints), [2, 3, 5, 8, 13]);
  const { tasks } = parsePlan(JSON.stringify(plan));
  for (const [index, t] of tasks.entries()) t.score = { complexity: 3 + index, explanation: "test" };
  const project = {
    tasks,
    scoring: { autoScore: true, autoSplit: true, splitAbove: 5, scale: "fibonacci" as const },
  };
  let calls = 0;
  const revised = await splitTasks(project, async () => {
    if (++calls === 1) return "[]";
    return JSON.stringify([task, { ...task, title: "Combine", instruction: "Combine results." }]);
  });
  assert.equal(calls, 3);
  assert.deepEqual(
    revised.replacements!.map((t) => [t.id, t.points]),
    [
      ["T002", 8],
      ["T003", 13],
    ],
  );
  assert.deepEqual(
    revised.tasks.map((t) => [t.id, t.dependencies]),
    [
      ["T001", []],
      ["T004", []],
      ["T005", ["T004"]],
      ["T006", ["T001", "T005"]],
      ["T007", ["T006"]],
    ],
  );
  await assert.rejects(
    splitTasks(project, async () => JSON.stringify([task, task])),
    /distinct/,
  );
});

it("uses the installed Anvil rules for all six dimensions", { skip: !process.env.ANVIL_SCORE_PYTHON }, () => {
  const { tasks } = parsePlan(JSON.stringify(plan));
  tasks[1].instruction = "Redesign the architecture. " + "document ".repeat(200);
  scoreTasks(tasks, process.env.ANVIL_SCORE_PYTHON);
  assert.equal(tasks[0].score?.complexity, 2);
  assert.equal(tasks[1].score?.complexity, 4);
  assert.equal(tasks[1].score?.explanation.split("\n").length, 6);
});

it("finds a late source in a large tree and reuses space from skipped excerpts", async () => {
  const dir = mkdtempSync(join(tmpdir(), "source-review-"));
  try {
    git(dir, "init", "-q", "-b", "main");
    const object = (args: string[], input: string) =>
      execFileSync("git", args, { cwd: dir, input, encoding:"utf8" }).trim();
    const empty = object(["hash-object","-w","--stdin"], "  \n");
    const source = object(["hash-object","-w","--stdin"], "// " + "x".repeat(760) + " deadline\n");
    // Exceed 8 MiB of ls-tree output without creating thousands of working files.
    const rows = Array.from({ length: 40000 }, (_, i) => "100644 blob " + empty + "\tmodule" + i + "-".repeat(150) + ".js\n");
    const tree = object(["mktree"], rows.join("") + "100644 blob " + empty + "\tblank.js\n100644 blob " + source + "\tz-deadline.js\n");
    const commit = git(dir, "commit-tree", tree, "-m", "Large source tree");
    const review = { commit, ranges: [], turns: [] };
    const result = await inspectRepository(dir, review, "deadline", 1200, new AbortController().signal, async paths => {
      assert.match(paths, /z-deadline\.js/);
      return '[{"path":"blank.js"},{"path":"z-deadline.js"}]';
    });
    assert.deepEqual(result.review.ranges, [{path:"z-deadline.js", first:1, last:1}]);
    assert.match(result.text, / deadline/);
    assert.equal(requestsReview("See e.g. bench.example.test"), false);
    for (const prompt of ["Check src/holds.js", "Check src/holds.js.", "What is in [src/holds.js]?", "Draft (PRD)!"])
      assert.equal(requestsReview(prompt), true, prompt);
  } finally {
    rmSync(dir, {recursive:true, force:true});
  }
});

it("accepts repository names and canonical GitHub HTTPS URLs only", () => {
  for (const input of ["example/site", "https://github.com/example/site.git", "https://github.com/example/site/"])
    assert.equal(githubRepository(input), "example/site");
  for (const invalid of [null, "file:///tmp", "ssh://github.com/example/site", "https://other.example.test/user/site",
    "https://@github.com/example/site", "example/site?query", "example/..", "example/site/tree/main", "-p/name"])
    assert.equal(githubRepository(invalid), undefined);
});

it("uses the owner helper only on explicit clones and publishes only a checked folder", async () => {
  const root = mkdtempSync(join(tmpdir(), "bench-clone-"));
  const fixture = join(root, "source");
  initWorkspace(fixture, "Local test repository");
  const plugin = createAnvilSwarmPlugin({
    socketPath: join(root, "test.sock"), dbPath: join(root, "board.db"), startStallMonitor: false,
    chatFetch: async () => { throw new Error("No inference during clone"); },
  });
  await plugin.start();
  const open = () => createProjects({
    root, binary: "unused", models: ["anvil/llm.primary"], ownerGithubCli: true,
  }, plugin.store, fetch);
  let runtime = open();
  const original = childProcess.execFile;
  const helpers: boolean[] = [];
  // Substitute a local transport only. Run real Git checkout and reserved-path checks.
  childProcess.execFile = ((file, args, options, callback) => {
    if (args.includes("clone")) {
      assert.equal(args.at(-2), "https://github.com/example/site.git");
      assert.equal(options.env.GIT_ALLOW_PROTOCOL, "https");
      helpers.push(args.some(arg => arg.includes("gh auth git-credential")));
      args = ["clone", "--no-checkout", "--quiet", "--", fixture, "."];
      options = { ...options, env: { ...options.env, GIT_ALLOW_PROTOCOL: "file" } };
    } else assert.equal(options.env.GH_CONFIG_DIR, undefined);
    return original(file, args, options, callback);
  }) as typeof original;
  syncBuiltinESMExports();
  const clone = async (name: string, usePrivate: boolean) => {
    const state = runtime.change("general", {
      action: "clone-github", name, repository: "example/site", private: usePrivate,
    });
    assert.equal(state.cloning, name);
    assert.throws(() => runtime.change("general", { action: "select-folder", name: "" }), /Wait/);
    while (runtime.view("general").cloning) await new Promise(resolve => setTimeout(resolve, 10));
    return runtime.view("general");
  };
  try {
    const first = await clone("Site", true);
    assert.equal(first.activeFolder, "Site");
    const folders = join(root, first.directory, "folders");
    assert.equal(git(join(folders, "Site"), "status", "--porcelain"), "");
    assert.doesNotMatch(readFileSync(join(folders, "Site", ".git/config"), "utf8"), /credential|helper/);
    // Block the atomic metadata rename after Git starts but before registration.
    const metadata = join(root, first.directory, "channel.json");
    const interrupted = clone("Retry", false);
    renameSync(metadata, metadata + ".saved");
    mkdirSync(metadata);
    const rejected = await interrupted;
    assert.ok(rejected.folderError);
    assert.equal(rejected.activeFolder, "Site");
    assert.deepEqual(readdirSync(folders), ["Site"]);
    assert.deepEqual(readdirSync(join(root, first.directory)).sort(), ["channel.json", "channel.json.saved", "folders"]);
    rmSync(metadata, { recursive: true });
    renameSync(metadata + ".saved", metadata);
    assert.equal((await clone("Retry", false)).activeFolder, "Retry");
    runtime.change("general", { action: "select-folder", name: "Site" });
    writeFileSync(join(fixture, ".state-home"), "reserved");
    git(fixture, "add", "-f", ".state-home");
    git(fixture, "commit", "-qm", "Reserved path");
    const failed = await clone("Broken", false);
    assert.match(failed.folderError!, /reserved/);
    assert.equal(existsSync(join(folders, "Broken")), false);
    assert.deepEqual(helpers, [true, false, false, false]);
    runtime.stop();
    runtime = open();
    assert.equal(runtime.view("general").activeFolder, "Site");
  } finally {
    childProcess.execFile = original;
    syncBuiltinESMExports();
    runtime.stop();
    await plugin.stop();
    rmSync(root, { recursive: true, force: true });
  }
});

for (const layout of ["legacy", "channel", "shared", "named", "dirty"])
  it(layout + ": gates splits, integrates worktrees and reuses one worker until idle", async (context) => {
    const root = mkdtempSync(join(tmpdir(), "bench-worker-"));
    const dir = projectDirectory(root, "general");
    const project = {
      ...parsePlan(JSON.stringify({ ...plan, waves: [[task], [{ ...task, role: "Reviewer" }]] })),
      status: "approved",
      source: 3,
      revision: 1,
      digest: "abc",
      scoring: { autoScore: false, autoSplit: false, splitAbove: 3 },
    };
    for (const [i, t] of project.tasks.entries()) {
      t.score = { complexity: i ? 3 : 4, explanation: "test" };
      t.status = "queued";
    }
    const limits = {
      parallelism: 2,
      contextTokens: 8192,
      workerModel: "anvil/llm.primary",
      idleMinutes: 5,
      lifetimeMinutes: 30,
    };
    const named = layout === "named" || layout === "dirty";
    const primary = named ? join(dir, "folders", "Site") : join(dir, "repository");
    if (named) {
      Object.assign(project, { workspaceFolder: "Site" });
      initWorkspace(join(dir, "folders", "Other"), "Unchanged");
    }
    if (layout === "legacy") initWorkspace(join(dir, "plan-3"), renderPlan(project));
    else {
      const { branch, draftPath } = projectWorktree(dir, 3, renderPlan(project), undefined, primary);
      Object.assign(project, { branch, draftPath, mode: layout === "shared" ? "shared" : "isolated" });
    }
    writeFileSync(
      join(dir, "channel.json"),
      JSON.stringify({ limits, projects: [{ ...project, markdown: renderPlan(project) }],
        ...(named && { folders: [{ name: "Site" }, { name: "Other" }], activeFolder: "Other" }) }),
    );
    // The fixture emulates approval and claims without calling Anvil.
    const scoring = join(root, "score.mjs");
    writeFileSync(
      scoring,
      "#!" +
        process.execPath +
        "\n" +
        `
    import { readFileSync } from "node:fs";
    const tasks = JSON.parse(readFileSync(0, "utf8"));
    console.log(JSON.stringify(Object.fromEntries(tasks.map(t => [t.id, {complexity:3, explanation:"at threshold"}]))));
  `,
      { mode: 0o700 },
    );
    const fixture = join(root, "fixture.mjs");
    writeFileSync(
      fixture,
      "#!" +
        process.execPath +
        "\n" +
        `
    import {readFileSync,existsSync,writeFileSync} from "node:fs";
    import {execFileSync} from "node:child_process";
    const args = process.argv.slice(2);
    let data = {};
    if (args.includes("parse")) {
      if (args[args.indexOf("--base-revision")+1] !== "1" || args[args.indexOf("--base-digest")+1] !== "abc") process.exit(1);
      const markdown = readFileSync(args[args.indexOf("--file")+1],"utf8");
      writeFileSync("../revision",markdown);
      data = {task_count:3};
    } else if (args.includes("approve")) writeFileSync("../approved","");
    else if (args.includes("plan")) writeFileSync("../planned","");
    else if (args.includes("prd")) {
      const revised = existsSync("../revision");
      const markdown = readFileSync(revised?"../revision":existsSync("draft.md")?"draft.md":"bench-projects/plan-3/draft.md","utf8");
      const digest = (await import("node:crypto")).createHash("sha256").update(markdown).digest("hex");
      data={is_approval_current:!revised||existsSync("../approved"),source_sha256:revised?digest:"abc",revision:revised?2:1,markdown};
    } else if (args.includes("show")) data = {status:existsSync("../submitted-"+args.at(-1))?"done":"ready"};
    else if (args.includes("claim")) {
      let worktree_path = process.cwd();
      if (!existsSync("../repository") && !existsSync("../folders")){
        worktree_path += "-"+args[args.indexOf("claim")+1].split(":")[1];
        execFileSync("git",["worktree","add","--detach",worktree_path]);
      }
      data = {claim:{claim_id:"fixture"},worktree_path};
    } else if (args.includes("submit")) {
      if (existsSync("../fail-submit")) process.exit(1);
      writeFileSync("../submitted-"+args[args.indexOf("submit")+1],"");
    } else if (args.includes("release")) data = {};
    else process.exit(1);
    console.log(JSON.stringify({ok:true,data}));
  `,
      { mode: 0o700 },
    );
    const calls: string[] = [];
    const router: typeof fetch = async (_, init) => {
      const messages = JSON.parse(String(init?.body)).messages;
      calls.push(messages[1].content);
      const content = messages[0].content.startsWith("Split")
        ? JSON.stringify([
            { title: "Shot list", instruction: "Outline the timing", acceptance: "List six shots" },
            { title: "Timeline", instruction: "Write the final timeline", acceptance: "Changed by model" },
          ])
        : "Finished " + calls.length;
      return Response.json({ choices: [{ message: { content } }], usage: { total_tokens: 40 } });
    };
    const plugin = createAnvilSwarmPlugin({
      dbPath: join(root, "chat.db"),
      socketPath: join(root, "chat.sock"),
      startStallMonitor: false,
      chatFetch: router,
    });
    await plugin.start();
    const runtime = createProjects(
      { root, binary: fixture, models: [limits.workerModel], scorePython: scoring },
      plugin.store,
      router,
    );
    const change = (action: string, options = {}) =>
      runtime.change("general", { action, source: 3, digest: "abc", ...options });
    try {
      const legacy = runtime.view("general").projects[0];
      assert.equal(legacy.scoring.splitAbove, 5);
      assert.deepEqual(
        legacy.tasks.map((t) => t.score?.points),
        [8, 5],
      );
      assert.throws(
        () => change("scoring", { autoScore: true, autoSplit: true, splitAbove: 6 }),
        /threshold/,
      );
      assert.throws(() => change("start"), /Split tasks above/);
      change("scoring", { autoScore: true, autoSplit: true, splitAbove: 5 });
      assert.throws(() => change("start"), /splitting/);
      await new Promise((resolve) => setImmediate(resolve));
      const revised = runtime.view("general").projects[0];
      assert.equal(revised.revision, 2, revised.scoringError);
      assert.equal(revised.status, "draft");
      assert.equal(revised.tasks[1].acceptance, task.acceptance);
      assert.deepEqual(
        revised.tasks.map((t) => [t.id, t.wave, t.dependencies, t.status, t.score]),
        [
          ["T003", 1, [], "proposed", undefined],
          ["T004", 2, ["T003"], "proposed", undefined],
          ["T002", 3, ["T004"], "proposed", undefined],
        ],
      );
      assert.deepEqual(revised.replacements?.[0].children, ["T003", "T004"]);
      assert.doesNotMatch(revised.markdown, /### T001/);
      assert.equal(existsSync(join(dir, "approved")), false);
      assert.throws(() => change("approve", { revision: 1 }), /current PRD/);
      const current = { digest: revised.digest, revision: 2 };
      if (layout !== "channel") change("merge-policy", { ...current, autoMerge: true });
      assert.throws(() => change("start", current), /Approve first/);
      assert.throws(() => change("approve", { ...current, revision: 1 }), /Review this draft/);
      change("approve", current);
      assert.equal(existsSync(join(dir, "planned")), true);
      assert.ok(runtime.view("general").projects[0].tasks.every((t) => t.score?.points === 5));
      assert.throws(() => change("start", { ...current, revision: 1 }), /current revision/);
      if (layout === "dirty") {
        const before = git(primary, "rev-parse", "project/plan-3");
        writeFileSync(join(primary, "unrelated.txt"), "keep");
        change("start", current);
        await new Promise(resolve => setImmediate(resolve));
        const failed = runtime.view("general").projects[0];
        assert.equal(failed.status, "paused");
        assert.match(failed.tasks[0].error!, /before publishing/);
        assert.equal(git(primary, "rev-parse", "project/plan-3"), before);
        assert.equal(readFileSync(join(primary, "unrelated.txt"), "utf8"), "keep");
        return;
      }
      if (layout === "shared") {
        const fail = join(dir, "fail-submit");
        writeFileSync(fail, "");
        change("start", current);
        await new Promise(resolve => setImmediate(resolve));
        const failed = runtime.view("general").projects[0];
        assert.equal(failed.status, "paused");
        const worktree = join(dir, "plan-3");
        const commit = git(worktree, "rev-parse", "HEAD");
        assert.equal(failed.tasks[0].commit, commit);
        rmSync(fail);
        const unrelated = join(worktree, "unrelated.txt");
        writeFileSync(unrelated, "keep");
        change("start", current);
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(git(worktree, "rev-parse", "HEAD"), commit);
        assert.equal(readFileSync(unrelated, "utf8"), "keep");
        assert.match(runtime.view("general").projects[0].tasks[0].error!, /shared worktree/);
        rmSync(unrelated);
        const unavailable = context.mock.method(plugin.store, "hireMember", () => {
          throw new Error("Worker unavailable");
        });
        change("start", current);
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(unavailable.mock.callCount(), 1);
        unavailable.mock.restore();
        assert.equal(runtime.view("general").projects[0].status, "paused");
        assert.equal(git(worktree, "rev-parse", "HEAD"), commit);
        change("start", current);
        await new Promise(resolve => setImmediate(resolve));
        const resumed = runtime.view("general").projects[0];
        assert.equal(resumed.status, "complete", resumed.tasks.map(t => t.error).join(","));
        assert.notEqual(resumed.tasks[0].commit, commit);
        assert.equal(git(worktree, "status", "--porcelain"), "");
        assert.equal(new Set(resumed.tasks.map(t => t.worktree)).size, 1);
        return;
      }
      change("start", current);
      assert.equal(existsSync(join(dir, "planned")), true);
      await new Promise((resolve) => setImmediate(resolve));
      if (layout === "channel") {
        for (let index = 0; index < 3; index++) {
          const pending = runtime.view("general").projects[0];
          assert.equal(pending.status, "review");
          const t = pending.tasks[index];
          assert.equal(t.status, "review");
          assert.ok(t.diff && t.commit && t.reviewBase);
          const patch = { ...current, task:t.id, commit:t.commit, base:t.reviewBase };
          assert.throws(() => change("review-task", { ...patch, decision:"changes", feedback:"  " }), /notes/);
          assert.throws(() => change("review-task", { ...patch, decision:"merge", base:"stale" }), /diff/);
          assert.equal(git(primary, "rev-parse", "HEAD"), t.reviewBase);
          change("review-task", { ...patch, decision:"merge" });
          await new Promise(resolve => setImmediate(resolve));
        }
      }
      const result = runtime.view("general").projects[0];
      assert.equal(result.status, "complete", result.tasks.map((t) => t.error).join(","));
      const [a, integration, b] = result.tasks;
      assert.match(calls[2], /Finished 2/);
      assert.match(calls[3], /Finished 3/);
      assert.equal(new Set(result.tasks.map((t) => t.worktree)).size, 3);
      if (named) {
        assert.equal(runtime.view("general").activeFolder, "Other");
        assert.equal(git(join(dir, "folders", "Other"), "rev-list", "--count", "HEAD"), "1");
      }
      if (layout === "channel" || named) {
        for (const task of result.tasks) {
          assert.match(task.branch!, /^worker[/]plan-3[/]/);
          assert.match(task.diff!, /diff --git/);
          for (const branch of ["project/plan-3", "main"])
            git(primary, "merge-base", "--is-ancestor", task.commit!, branch);
        }
      }
      assert.deepEqual(integration.changedFiles, ["deliverables/T004.md"]);
      assert.equal(a.agent, "editor");
      assert.equal(b.agent, a.agent);
      assert.equal(a.expiresAt, b.expiresAt);
      assert.notEqual(a.worktree, b.worktree);
      assert.deepEqual(b.changedFiles, ["deliverables/T002.md"]);
      assert.match(runtime.assignment("general", "editor")!, /T002/);
      const worker = () => plugin.store.getMember("general", "editor")!;
      assert.equal(worker().tokensUsed, 120);
      assert.equal(worker().archived, false);
      const now = b.finishedAt!;
      let elapsed = 240000;
      context.mock.method(Date, "now", () => now + elapsed);
      runtime.chatActivity("general", "editor", true);
      elapsed += 90000;
      runtime.expire();
      assert.equal(worker().archived, false);
      runtime.chatActivity("general", "editor", false);
      elapsed += 299999;
      runtime.expire();
      assert.equal(worker().archived, false);
      elapsed += 1;
      runtime.expire();
      assert.equal(worker().archived, true);
      assert.equal(runtime.view("general").projects[0].tasks[2].result, "Finished 4");
    } finally {
      runtime.stop();
      await plugin.stop();
      rmSync(root, { recursive: true, force: true });
    }
  });

it(
  "binds PRD Lead decisions and files to the correct project on a private channel repository",
  { skip: !binary },
  async () => {
    const root = mkdtempSync(join(tmpdir(), "bench-intake-"));
    const origin = join(root, "source");
    initWorkspace(origin, "Source snapshot");
    writeFileSync(join(origin, "draft.md"), "Local, uncommitted");
    let fileId = "";
    const router = async (_url: unknown, init?: RequestInit) => {
      const input = JSON.parse(String(init?.body)).messages.at(-1).content;
      if (input.startsWith('{"questions":')) {
        const content = JSON.stringify([{number:1, multiple:false, choices:["Beginners", "Experts"]}]);
        return Response.json({ choices: [{ message: { content } }] });
      }
      assert.match(input, /24 frames/);
      const draft = {
        ...plan,
        questions: ["Who is the audience?"],
        waves: [[{ ...task, fileIds: [fileId] }]],
      };
      return Response.json({ choices: [{ message: { content: JSON.stringify(draft) } }] });
    };
    const plugin = createAnvilSwarmPlugin({
      socketPath: join(root, "chat.sock"),
      dbPath: join(root, "board.db"),
      chatFetch: router,
      startStallMonitor: false,
    });
    await plugin.start();
    const { store } = plugin;
    const boardId = "general";
    store.hireMember({ boardId, name: "lead", roleId: "prd-lead" });
    const runtime = createProjects(
      { root, binary: binary!, repositories: { general: origin }, models: ["anvil/llm.primary"] },
      store,
      router,
    );
    try {
      assert.throws(() => runtime.change(boardId, {action:"directory", folder:"bad folder"}), /folder name/);
      const selected = runtime.change(boardId, {action:"directory", folder:"assets"});
      assert.equal(selected.directory, join(basename(projectDirectory(root, boardId)), "work", "assets"));
      const state = runtime.change(boardId, {
        action: "upload",
        name: "timing.txt",
        data: Buffer.from("24 frames").toString("base64"),
      });
      assert.throws(() => runtime.change(boardId, {action:"directory", folder:"other"}), /before drafting/);
      fileId = state.files![0].id;
      store.createBoard({ boardId: "other" });
      assert.throws(() => runtime.attachments("other", [fileId]), /unavailable/);
      const startDraft = async () => {
        const { seq: source } = store.postMessage({
          boardId,
          from: "lead",
          kind: "message",
          body: "A storyboard [file:" + fileId + "]",
        });
        runtime.change(boardId, { action: "draft", source });
        await new Promise((resolve) => setImmediate(resolve));
        const result = runtime.view(boardId);
        assert.equal(result.error, undefined);
        const draft = result.projects[0];
        assert.equal(draft.branch, "project/plan-" + source);
        assert.equal(draft.base, git(origin, "rev-parse", "HEAD"));
        assert.deepEqual(draft.tasks[0].fileIds, [fileId]);
        return { source, digest: draft.digest, revision: draft.revision };
      };
      const first = await startDraft();
      const options = { ...first, action: "question-options" };
      assert.deepEqual(await runtime.questionOptions(boardId, options), [
        {question:"Who is the audience?", multiple:false, choices:["Beginners", "Experts"]},
      ]);
      assert.throws(() => runtime.chatAnswers(boardId, { action:"reply-questions", source:first.source, answers:["Experts"] }), /current draft/);
      assert.throws(() => runtime.change(boardId, { ...first, action: "approve" }), /open questions/);
      assert.throws(
        () => runtime.change(boardId, { ...first, action: "answer", answers: [" "] }),
        /plan field/,
      );
      const revised = runtime.change(boardId, { ...first, action: "answer", answers: ["Beginners"] })
        .projects[0];
      assert.equal(revised.status, "draft");
      assert.equal(revised.revision, 2);
      assert.match(revised.markdown, /Beginners/);
      assert.deepEqual(revised.questions, []);
      await assert.rejects(runtime.questionOptions(boardId, options), /current draft/);
      assert.throws(
        () => runtime.change(boardId, { ...first, action: "mode", mode: "shared" }),
        /current PRD/,
      );
      const edit = {
        action: "edit-task", task: revised.tasks[0].id, source: first.source, revision: revised.revision,
        digest: revised.digest, instruction: "Write for beginners.", acceptance: revised.tasks[0].acceptance,
      };
      const edited = runtime.change(boardId, edit).projects[0];
      assert.equal(edited.revision, 3);
      assert.match(edited.markdown, /Write for beginners/);
      assert.throws(() => runtime.change(boardId, edit), /current PRD/);
      const second = await startDraft();
      const channel = join(projectDirectory(root, boardId), "work", "assets");
      assert.equal(runtime.view(boardId).projects.length, 2);
      assert.equal(git(join(channel, "repository"), "remote"), "");
      for (const { source } of [first, second]) {
        const dir = join(channel, "plan-" + source);
        assert.equal(readFileSync(join(dir, "draft.md"), "utf8"), "Source snapshot");
        assert.equal(
          git(dir, "rev-parse", "--path-format=absolute", "--git-common-dir"),
          join(channel, "repository", ".git"),
        );
      }
      assert.equal(readFileSync(join(origin, "draft.md"), "utf8"), "Local, uncommitted");
      assert.equal(git(origin, "branch", "--list"), "* main");
    } finally {
      runtime.stop();
      await plugin.stop();
      rmSync(root, { recursive: true, force: true });
    }
  },
);

it("reports one failed clarification and stays quiet on task cancellation", async () => {
  const root = mkdtempSync(join(tmpdir(), "bench-guidance-"));
  const task = new AbortController();
  const router = async () => {
    task.abort();
    throw new Error("Interrupted");
  };
  const plugin = createAnvilSwarmPlugin({
    socketPath:join(root,"chat.sock"), dbPath:join(root,"chat.db"), startStallMonitor:false, chatFetch:router,
  });
  await plugin.start();
  const runtime = createProjects({root,binary:"/unused",models:["anvil/llm.primary"]},plugin.store,router);
  try {
    plugin.store.hireMember({boardId:"general",name:"writer",roleId:"implementer"});
    const errors = () => plugin.store.getPosts("general").filter(p => p.from === "system");
    await assert.rejects(runtime.clarify("general","writer","How many?",1,false,task.signal), /Interrupted/);
    assert.equal(errors().length,0);
    const posts = plugin.store.getPosts("general").length;
    await assert.rejects(runtime.clarify("general","writer","How many?",1,false,task.signal), {name:"AbortError"});
    assert.equal(plugin.store.getPosts("general").length,posts);
    await runtime.clarify("general","writer","How many?",2,true);
    assert.equal(errors().length,1);
  } finally {
    runtime.stop();
    await plugin.stop();
    rmSync(root,{recursive:true,force:true});
  }
});

it("allows longer reasoning while respecting the agent context and rejecting truncated plans", async () => {
  const budgets: number[] = [];
  const router: typeof fetch = async (_url, options) => {
    budgets.push(JSON.parse(String(options?.body)).max_tokens);
    return Response.json({ choices: [{ finish_reason: "length", message: { content: "partial" } }] });
  };
  for (const context of [16384, 4096]) {
    const result = await generateText(router, "anvil/llm.primary", context, "Plan", "Launch", new AbortController().signal);
    assert.equal(result.text, "");
  }
  await assert.rejects(generateText(router, "anvil/llm.primary", 1024, "x".repeat(2048), "Launch", new AbortController().signal), /context limit/);
  assert.equal(budgets.length, 2);
  assert.equal(budgets[0], 8192);
  assert.ok(budgets[1] > 0 && budgets[1] < 4096);
});

it("checks repository configuration and attachment dimensions", () => {
  for (const raw of ["{", "false", "[]", '{"launch":"relative"}']) {
    assert.throws(() => configuredRepositories(raw), /ANVIL_CHANNEL_REPOSITORIES/);
  }
  assert.deepEqual(configuredRepositories('{"launch":"/source"}'), { launch: "/source" });
  const root = mkdtempSync(join(tmpdir(), "bench-files-"));
  try {
    const image = readFileSync(new URL("../../../docs/assets/channel.jpg", import.meta.url));
    const attach = (bytes: Buffer) => uploadFile(root, { name: "club.jpg", data: bytes.toString("base64") });
    assert.equal(attach(image).type, "image/jpeg");
    const frame = image.indexOf(Buffer.from([0xff, 0xc0]));
    assert.ok(frame > 0);
    image.writeUInt16BE(4097, frame + 7);
    assert.throws(() => attach(image), /4096/);
    assert.throws(() => attach(Buffer.from("ffd8ff00ffd9", "hex")), /valid JPEG/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("requires a completed non-empty framework run for both worker runtimes", {
  skip: process.env.ANVIL_TEST_SANDBOX !== "1",
}, async () => {
  const root = mkdtempSync(join(tmpdir(), "bench-runner-"));
  try {
    for (const [module, test, passing, empty] of [
      ["T001.py", "T001_test.py", "import unittest\nclass Test(unittest.TestCase):\n def test_ok(self): self.assertEqual(1, 1)", "print('Ran 1 test in 0.0s')"],
      ["T001.js", "T001.test.js", "require('node:test')('ok', () => {})", "console.log('# pass 1')"],
    ]) {
      const files = [join(root, module), join(root, test)];
      writeFileSync(files[0], "");
      writeFileSync(files[1], passing);
      await sandboxTest(files, [], AbortSignal.timeout(20000));
      writeFileSync(files[1], empty);
      await assert.rejects(sandboxTest(files, [], AbortSignal.timeout(20000)));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("tests real repository edits and holds the exact commit until an owner decision", {
  skip: !binary || process.env.ANVIL_TEST_DISPOSABLE_PRDS !== "1",
}, async () => {
  const root = mkdtempSync(join(tmpdir(), "bench-disposable-"));
  const origin = join(root, "origin");
  initWorkspace(origin, "Example");
  writeFileSync(join(origin, "duration.js"), "module.exports = 37;\n");
  writeFileSync(join(origin, "duration.test.js"), "require('node:test')('duration',()=>require('node:assert').equal(require('./duration'),45))\n");
  git(origin, "add", ".");
  git(origin, "commit", "-qm", "Duration");
  const base = git(origin, "rev-parse", "HEAD");
  const tools = join(root, ".bench-tools");
  mkdirSync(join(tools, "skills", "writing"), {recursive:true});
  writeFileSync(join(tools, "skills", "writing", "SKILL.md"), "Use plain language.");
  writeFileSync(join(tools, "mcp.json"), JSON.stringify({mcpServers:{"anvil-rs":{
    command:"anvil-rs", transport:"stdio", tools:["list_tasks","status"],
  }}}));
  const settings = ["skill:writing","mcp:anvil-rs.list_tasks","mcp:anvil-rs.status"];
  const sourceTask = {...task, title:"Change duration", instruction:"Set duration.js to 45 minutes",
    acceptance:"Existing duration test passes", kind:"repository", paths:["duration.js"], suite:"node"};
  let attempts = 0;
  let asked = false;
  const router: typeof fetch = async (_, init) => {
    const [system, user] = JSON.parse(String(init?.body)).messages;
    let answer;
    if (system.content.startsWith("As coordinator")) answer = settings;
    else if (system.content.startsWith("Answer one blocker")) {
      assert.match(user.content, /Which unit/);
      return Response.json({choices:[{message:{content:"Use minutes."}}],usage:{total_tokens:12}});
    } else if (system.content.startsWith("You are a project worker")) {
      assert.equal(JSON.parse(String(init?.body)).reasoning_effort, "low");
      assert.match(system.content, /Use plain names/);
      if (!asked) {
        asked = true;
        return Response.json({choices:[{message:{content:"\nREQUEST @coordinator | Which unit?  "}}],usage:{total_tokens:12}});
      }
      if (attempts === 0) assert.match(user.content, /Coordinator guidance: .*Use minutes/);
      assert.match(user.content, /Use plain language/);
      assert.match(user.content, /module.exports = 37/);
      assert.match(user.content, /"tasks":/);
      attempts++;
      if (attempts === 3) assert.match(user.content, /Add a comment/);
      answer = {summary:"Changed duration", edits:[{path:"duration.js",find:"37;",
        replace:attempts === 1 ? "44;" : attempts === 2 ? "45;" : "45; \/\/ minutes"}]};
    } else answer = {...plan, waves:[[sourceTask]]};
    return Response.json({choices:[{message:{content:JSON.stringify(answer)}}],usage:{total_tokens:30}});
  };
  const plugin = createAnvilSwarmPlugin({
    socketPath:join(root,"chat.sock"), dbPath:join(root,"chat.db"), startStallMonitor:false, chatFetch:router,
  });
  await plugin.start();
  const home = mkdtempSync(join(tmpdir(), "bench-catalog-"));
  const options = {root, binary:binary!, workbench:{home, origin:"https://bench.example.test"}, repositories:{general:origin}, models:["anvil/llm.primary"],scorePython:process.env.ANVIL_SCORE_PYTHON};
  assert.throws(() => createProjects({...options,guestProxy:true},plugin.store,router),/Guest channels/);
  // A lost parent directory on another channel must not disable registration or cleanup.
  plugin.store.createBoard({boardId:"missing"});
  const missing = projectDirectory(root,"missing");
  mkdirSync(missing,{recursive:true});
  writeFileSync(join(missing,"channel.json"),JSON.stringify({
    parentDirectory:"/missing", limits:{}, projects:[], folders:[{name:"lost",github:"example/lost"}],
  }));
  writeFileSync(join(root, ".bench-workbench.json"), "incomplete");
  let runtime = createProjects(options,plugin.store,router);
  try {
    const source = plugin.store.postMessage({boardId:"general", from:"coordinator", kind:"message",body:"New duration"}).seq;
    const view = () => runtime.view("general").projects[0];
    const change = (action:string, extra:object = {}) => runtime.change("general", {
      action, source, revision:view()?.revision, digest:view()?.digest, ...extra,
    });
    const wait = async (status:string) => {
      for(let i=0; i<400 && (!view() || view().status === "running"); i++)
        await new Promise(resolve=>setTimeout(resolve, 25));
      assert.equal(view()?.status, status, JSON.stringify([runtime.view("general").error, view()?.tasks[0].error, view()?.tasks[0].testResult]));
    };
    change("settings", {...runtime.view("general").limits, thinking:"low", instructions:"Use plain names.", workTools:settings});
    change("draft");
    await wait("draft");
    const primary = join(projectDirectory(root,"general"),"repository");
    const inspect = (...args: string[]) => JSON.parse(execFileSync(binary!, ["--json","--cwd",primary,...args],{
      encoding:"utf8",env:{PATH:"/usr/bin:/bin",HOME:home,ANVIL_RS_HOME:home},
    })).data;
    for (let i = 0; i < 100 && !view().workbench?.label; i++) await new Promise(resolve => setTimeout(resolve, 25));
    const [registered] = inspect("web","list").repositories;
    assert.equal(registered?.repo_root, primary);
    assert.equal(registered.native_writer, false);
    assert.equal(view().workbench?.label, registered.label);
    assert.equal(inspect("status").prd_count, 1);
    assert.equal(inspect("status").task_count, 0);
    change("scoring", {autoScore:true,autoSplit:false,splitAbove:8});
    change("approve");
    assert.equal(inspect("status").task_counts_by_status.ready, 1, view().scoringError);
    assert.equal(inspect("status").active_claim_count, 0);
    change("start");
    await wait("paused");
    assert.equal(view().tasks[0].testResult?.passed,false);
    change("start");
    await wait("review");
    const proposed = view().tasks[0];
    assert.equal(proposed.testResult?.passed,true);
    assert.match(proposed.diff!,/module.exports = 45/);
    assert.equal(proposed.toolUsage?.length,3);
    const decision = (decision:string, t = view().tasks[0]) => change("review-task", {
      task:t.id, commit:t.commit, base:t.reviewBase, decision, feedback:"Add a comment for the unit",
    });
    decision("reject");
    assert.equal(view().tasks[0].status,"rejected");
    assert.throws(()=>decision("merge"),/current task commit/);
    decision("changes");
    await wait("review");
    runtime.stop();
    runtime = createProjects(options,plugin.store,router);
    assert.equal(git(primary,"rev-parse","HEAD"),base);
    assert.throws(()=>decision("merge",proposed),/current task commit/);
    assert.match(view().tasks[0].diff!,/minutes/);
    decision("merge");
    await wait("complete");
    assert.equal(readFileSync(join(primary,"duration.js"),"utf8"),"module.exports = 45; // minutes\n");
    assert.equal(git(origin,"rev-parse","HEAD"),base);
    assert.equal(inspect("status").task_counts_by_status.done, 1);
    assert.equal(inspect("web","list").count, 1);
    plugin.store.deleteBoard("general");
    for (let i = 0; i < 100 && inspect("web","list").count; i++) await new Promise(resolve => setTimeout(resolve, 25));
    assert.equal(inspect("web","list").count, 0);
    assert.equal(inspect("status").task_counts_by_status.done, 1);
    runtime.stop();
    const { createWorkbench } = await import("./workbench.ts");
    const catalog = createWorkbench(binary!,root,options.workbench);
    const signal = new AbortController().signal;
    const receipt = join(root,".bench-workbench.json");
    rmSync(receipt);
    mkdirSync(receipt);
    await catalog.reconcile([{directory:primary,label:registered.label}],signal);
    assert.equal(inspect("web","list").count, 0, "must save intent before enrollment");
    rmSync(receipt,{recursive:true});
    await catalog.reconcile([{directory:primary,label:"Bench · " + "x".repeat(300)}],signal);
    assert.equal(inspect("web","list").count,0);
    assert.deepEqual(JSON.parse(readFileSync(receipt,"utf8")),{}, "failed enrollment releases ownership");
    const wrapper = join(home, "lose-reply");
    writeFileSync(wrapper, '#!/bin/sh\nif [ "$3" = enroll ]; then "' + binary + '" "$@" >/dev/null && exit 1; fi\nexec "' + binary + '" "$@"\n', {mode:0o700});
    const interrupted = createWorkbench(wrapper,root,options.workbench);
    await interrupted.reconcile([{directory:primary,label:"Bench · recovered"}],signal);
    const [recovered] = inspect("web","list").repositories;
    assert.equal(JSON.parse(readFileSync(receipt,"utf8"))[primary].openedAt,recovered.opened_at);
    await catalog.reconcile([],signal);
    assert.equal(inspect("web","list").count,0);
    // A partial intent cannot adopt an unrelated manual registration at the same path.
    writeFileSync(receipt,JSON.stringify({[primary]:{label:registered.label}}));
    inspect("web","enroll",primary,"--read-only","--label",registered.label);
    await catalog.reconcile([],signal);
    assert.equal(inspect("web","list").count, 1, "do not remove manual entries even with the same label");
  } finally {
    rmSync(home,{recursive:true,force:true});
    runtime.stop();
    await plugin.stop();
    rmSync(root,{recursive:true,force:true});
  }
});

it("keeps later edits behind the split task that writes the same file", async () => {
  const code = { ...task, kind:"repository", suite:"cargo", paths:["lib.rs"] };
  const { tasks } = parsePlan(JSON.stringify({ ...plan, waves:[[code,task],[code]] }));
  tasks[0].score = {complexity:5, explanation:"test"};
  tasks[2].dependencies = ["T002"];
  const revision = await splitTasks({ tasks, scoring:{autoScore:true,autoSplit:true,splitAbove:3} },
    async () => JSON.stringify([task, { ...task, kind:"repository", title:"Integrate",instruction:"Integrate" }]));
  const later = revision.tasks.find(t => t.id === "T003")!;
  assert.equal(later.wave, 3);
  assert.deepEqual(later.dependencies, ["T002","T005"]);
});

it("finds inline checks for existing output conventions despite repeated generic terms", async () => {
  const repo = mkdtempSync(join(tmpdir(), "bench-evidence-"));
  try {
    initWorkspace(repo, "Existing formats");
    writeFileSync(join(repo,"dump.rs"), "let report = json!({});\n".repeat(25));
    writeFileSync(join(repo,"cli.rs"), "#[test]\nfn missing_usage() { assert!(json_output.usage.is_null()); }");
    writeFileSync(join(repo,"status.rs"), "fn missing_usage_json() { let usage = null; }");
    git(repo, "add", ".");
    git(repo, "commit", "-qm", "Output convention");
    const review = { commit: git(repo, "rev-parse", "HEAD"), ranges: [], turns: [] };
    const hits = await questionEvidence(repo,review,["Should missing usage be null in JSON?"],4096,new AbortController().signal);
    assert.deepEqual(hits.map(h => h.range.path), ["status.rs","cli.rs"]);
  } finally {
    rmSync(repo,{recursive:true,force:true});
  }
});

it("checks facts beyond the initial excerpts and pins only product choices into the preview", async () => {
  const root = mkdtempSync(join(tmpdir(), "bench-decisions-"));
  const source = join(root, "source");
  initWorkspace(source, "Delivery constraints");
  writeFileSync(join(source,"metrics.js"), "export const reported_bytes = 42;");
  writeFileSync(join(source,"bundle.test.js"), "assert.equal(bundle.files.length, 7);");
  git(source, "add", ".");
  git(source, "commit", "-qm", "Committed behavior");
  const commit = git(source, "rev-parse", "HEAD");
  const plugin = createAnvilSwarmPlugin({socketPath:join(root,"chat.sock"),dbPath:join(root,"db"),
    startStallMonitor:false, chatFetch:async () => { throw Error("Unexpected chat"); }});
  await plugin.start();
  let mode = "truncated";
  const runtime = createProjects({root,binary:"/unused",models:["anvil/llm.primary"],repositories:{general:source}},
    plugin.store, async (_, init) => {
      const { messages } = JSON.parse(String(init?.body));
      const reply = (data: object) => Response.json({choices:[{message:{content:JSON.stringify(data)}}],usage:{total_tokens:10}});
      if (messages[0].content.startsWith("Verify proposed")) {
        if (mode === "truncated") {
          mode = "retry";
          return Response.json({choices:[{finish_reason:"length"}],usage:{total_tokens:10}});
        }
        if (mode === "retry") assert.equal(JSON.parse(String(init?.body)).max_tokens,8192);
        const { sources } = JSON.parse(messages[1].content);
        const index = sources.findIndex((s: string) => s.includes("reported_bytes = 42"));
        assert.ok(index >= 0);
        if (mode === "stale") git(source, "commit", "--allow-empty", "-qm", "Changed");
        return reply([{number:1,kind:"verified",source:mode === "invalid" ? 999 : index + 1,
          note:"Reported bytes are exposed.",choice:"Should we show them on mobile?"},
          {number:2,kind:"settled",note:"The owner chose seven files."}]);
      }
      return reply({...plan, questions:["Where is the reported count?"]});
    });
  try {
    const request = "@coordinator, please verify reported bytes. Also preserve the seven-file bundle.";
    const initial = {commit, ranges:[{path:"draft.md",first:1,last:1}],turns:[]};
    const example = "Reads `value?.count` from /api?limit=10.\n```ts\nconst n = ok ? x : y;\n```\n";
    const check = () => runtime.verifyQuestions("general",initial,request,
      example + "1. Are bytes reported and should we show them on mobile?\n2. _Should we keep seven files?_");
    const result = await runtime.reviewCode("general","coordinator",initial,request,16000,
      new AbortController().signal,[],request);
    assert.match(result.text,/reported_bytes = 42/);
    assert.match(result.text,/bundle.files.length, 7/);
    assert.deepEqual(result.review.ranges.map(r=>r.path).sort(),["bundle.test.js","draft.md","metrics.js"]);
    const verified = await check();
    assert.ok(verified.body.startsWith(example + "Verified · "));
    const previewFor = async (requestId: string, answer: typeof verified) => {
      runtime.saveReview("general",requestId,answer.review);
      const post = plugin.store.postMessage({boardId:"general",from:"coordinator",kind:"message",requestId,body:answer.body});
      runtime.change("general",{action:"draft",source:post.seq});
      for(let i=0; i<100 && runtime.view("general").drafting; i++) await new Promise(resolve=>setTimeout(resolve,10));
      return runtime.view("general").draftPreview!;
    };
    const preview = await previewFor("chat:1:coordinator:answer:repo",verified);
    assert.deepEqual(preview.plan.questions,["Should we show them on mobile?"]);
    assert.equal(preview.plan.evidence!.ranges.at(-1)?.path,"metrics.js");
    runtime.change("general",{action:"discard-draft",source:preview.source,digest:preview.digest});
    const settled = await runtime.verifyQuestions("general",initial,request,example);
    const second = await previewFor("chat:2:coordinator:answer:repo",settled);
    assert.deepEqual(second.plan.questions,[]);
    mode = "invalid";
    await assert.rejects(check, /verify the proposed questions/);
    mode = "stale";
    await assert.rejects(check, /active repository changed/);
  } finally {
    runtime.stop();
    await plugin.stop();
    rmSync(root,{recursive:true,force:true});
  }
});

it("repairs same-wave writers against the chat graph and withholds unresolved previews", async () => {
  const root = mkdtempSync(join(tmpdir(), "bench-wave-"));
  const plugin = createAnvilSwarmPlugin({socketPath:join(root,"chat.sock"),dbPath:join(root,"db"),
    startStallMonitor:false, chatFetch:async () => { throw Error("Unexpected chat"); }});
  await plugin.start();
  let fixes = 0;
  const code = { ...task, kind:"repository", suite:"cargo", paths:["lib.rs"] };
  const runtime = createProjects({root,binary:"/unused",models:["anvil/llm.primary"]}, plugin.store, async (_, init) => {
    const { messages } = JSON.parse(String(init?.body));
    const reply = (value: object) => Response.json({choices:[{message:{content:JSON.stringify(value)}}],usage:{total_tokens:10}});
    if (messages[0].content.startsWith("Separate conflicting edits")) {
      assert.match(messages[1].content, /Wave 2 · T002 and T003 both edit lib.rs/);
      fixes++;
      const update = { ...code, paths:fixes === 2 ? ["lib.rs","test.rs"] : ["test.rs"] };
      return reply({T002:code, T003:fixes === 3 ? {paths:update.paths} : update});
    }
    return reply({...plan, waves:[[{...code,id:"T001"}],[{...code,id:"T002"}],
      [{...code,id:"T003",paths:["lib.rs","test.rs"]}]]});
  });
  const draft = async () => {
    const post = plugin.store.postMessage({boardId:"general",from:"coordinator",kind:"message",
      body:"T001 (Wave 1) — Collect\nT002 (Wave 2) — Update\nT003 (Wave 2) — Test"});
    runtime.change("general", {action:"draft",source:post.seq});
    for (let i=0; i<20 && runtime.view("general").drafting; i++) await new Promise(resolve => setImmediate(resolve));
    return runtime.view("general");
  };
  try {
    const first = (await draft()).draftPreview!;
    assert.deepEqual(first.plan.tasks.map(t => [t.id,t.wave,t.scope?.paths]), [
      ["T001",1,["lib.rs"]],["T002",2,["lib.rs"]],["T003",2,["test.rs"]],
    ]);
    runtime.change("general",{action:"discard-draft",source:first.source,digest:first.digest});
    const second = await draft();
    assert.equal(second.draftPreview, undefined);
    assert.match(second.error!, /Wave 2 · T002 and T003 both edit lib.rs/);
    const missingInstruction = await draft();
    assert.equal(missingInstruction.draftPreview, undefined);
    assert.match(missingInstruction.error!, /Missing or oversized plan field/);
    assert.equal(fixes, 3);
  } finally {
    runtime.stop();
    await plugin.stop();
    rmSync(root,{recursive:true,force:true});
  }
});

it("validates Rust scopes and requires the offline Cargo suite", async () => {
  const { testRepository, validScope } = await import("./repository-worker.ts");
  const paths = ["board/src/lib.rs", "board/Cargo.toml"];
  const rust = {...task, kind:"repository", paths, suite:"cargo"};
  const draft = parsePlan(JSON.stringify({...plan, waves:[[rust]]}));
  assert.match(renderPlan(draft), /cargo test --locked --offline/);
  assert.deepEqual(parsePlan(JSON.stringify({...plan, waves:[{tasks:[rust]}]})), draft);
  assert.throws(() => parsePlan(JSON.stringify({...plan, waves:[{tasks:[rust], dependsOn:["T099"]}]})));
  assert.equal(validScope(["vendor/Cargo.toml"], "cargo"), false);
  assert.equal(validScope(["dist/ignored.rs"], "cargo"), false);
  assert.throws(() => parsePlan(JSON.stringify({...plan, waves:[[{...rust, kind:"text"}]]})), /repository task/);
  assert.equal(validScope(["board/src/lib.rs"], "node"), false);
  assert.equal(validScope(["../Cargo.toml"], "cargo"), false);
  assert.equal((await testRepository("/unused","cargo",new AbortController().signal,paths)).passed, false);
});

it("binds model details to chat IDs without collapsing the wave barriers", () => {
  const rows = "- **T001** (Wave 1) — Collect\nT002 (Wave 2) — Parse\nT003 (Wave 2) — Save\nT004 (Wave 3) [depends: T003] — Publish";
  const outline = taskOutline(rows);
  assert.deepEqual(taskOutline(rows + "\nT002, T003 and T004 can use the T001 result."),outline);
  for (const invalid of ["T002 and T099 can run together.", "T002 and T003 can run (Wave 1) — Replace"])
    assert.throws(() => taskOutline(rows + "\n" + invalid), /one line per task/);
  const details = outline.map(row => ({...task,id:row.id,title:row.title}));
  const expand = (entries:typeof details) => parsePlan(JSON.stringify({...plan,waves:[entries]}), outline);
  const draft = expand([...details].reverse());
  assert.deepEqual(draft.tasks.map(t => [t.id,t.title,t.dependencies,t.wave]), [
    ["T001","Collect",[],1], ["T002","Parse",["T001"],2], ["T003","Save",["T001"],2], ["T004","Publish",["T003"],3],
  ]);
  assert.throws(() => expand(details.slice(1)), /omitted/);
  assert.throws(() => expand([...details,details[0]]), /repeated/);
  assert.throws(() => taskOutline("T001 (Wave 1) [depends: T002] — Invalid"), /earlier waves/);
});

it("keeps one task per ID when an outline is followed by labeled task details", () => {
  const outline = "T001 (Wave 1) — Collect\nT002 (Wave 2) [depends: T001] — Publish";
  const details = "\n**T001 — conflict_files:** `src/lib.rs`. **conflict_group:** core\n### T002 — Acceptance criteria: CLI works";
  assert.deepEqual(taskOutline(outline + details), taskOutline(outline));
  const headings = "\n### T001 (Wave 1)\n- Edit: src/index.js\n### T002 (Wave 2) [depends: T001]";
  assert.deepEqual(taskOutline(outline + headings), taskOutline(outline));
  assert.deepEqual(taskOutline(outline + "\n**T001 (Wave 1)**\n**T002 (Wave 2)**"), taskOutline(outline));
  for (const bad of ["T002 (Wave 1)", "T002 (Wave 2) [depends: none]", "T003 (Wave 2)", "T002 (Wave 2) — New title"])
    assert.throws(() => taskOutline(outline + "\n### " + bad), /one line per task/);
  const section = "\nWave 2 tasks run in parallel.\n## Task detail\n\n**T001 — Snapshot collection**\n- Sources: src/lib.rs\n### T002 — Publication";
  assert.deepEqual(taskOutline(outline + section), taskOutline(outline));
  assert.deepEqual(taskOutline(outline + section.replace("## Task detail", "## Task details\nWave 2 tasks run in parallel.")), taskOutline(outline));
  assert.throws(() => taskOutline(outline + section + "\nWave 2: Delivery\nT002 — Duplicate"), /one line per task/);
  assert.throws(() => taskOutline(outline + section + "\n**T002 (Wave 2) — Duplicate**"), /one line per task/);
  assert.throws(() => taskOutline(outline + section + "\n**T003 — Unknown**"), /one line per task/);
  for (const invalid of ["T001 — Replace", "T001 (Wave 2) — conflict_files: other", "T003 — conflict_files: unknown"])
    assert.throws(() => taskOutline(outline + "\n" + invalid), /one line per task/);
});

it("executes only locked nonempty Cargo suites using a staged nested crate", {
  skip:process.env.ANVIL_TEST_SANDBOX !== "1",
}, async () => {
  const { testRepository } = await import("./repository-worker.ts");
  const root = mkdtempSync(join(tmpdir(), "bench-cargo-"));
  const run = (cargoVmDirectory = process.env.ANVIL_TEST_CARGO_VM) =>
    testRepository(root, "cargo", AbortSignal.timeout(30000), ["board/src/lib.rs"], {root, cargoVmDirectory});
  try {
    initWorkspace(root, "Cargo fixture");
    mkdirSync(join(root,"board","src"),{recursive:true});
    writeFileSync(join(root,"board","Cargo.toml"), '[package]\nname="sample"\nversion="0.1.0"\nedition="2021"\n');
    const file = join(root,"board/src/lib.rs");
    writeFileSync(file, '#[test] fn healthy() { assert!(!std::path::Path::new("/work/.git").exists()); assert!(!std::path::Path::new("/work/private.txt").exists()); assert!(std::fs::write("/work/unexpected","data").is_err()); }');
    git(root,"add","board");
    assert.equal((await run()).passed,false);
    writeFileSync(join(root,"private.txt"),"untracked");
    writeFileSync(join(root,"board","Cargo.lock"), 'version = 3\n[[package]]\nname = "sample"\nversion = "0.1.0"\n');
    git(root,"add","board");
    const first = await run();
    assert.equal(first.command,"cargo test --locked --offline --manifest-path board/Cargo.toml");
    assert.ok(first.passed, first.log);
    const unavailable = await run("not-an-absolute-image-directory");
    assert.equal(unavailable.passed, false);
    assert.match(unavailable.log, /Offline Cargo VM unavailable/);
    for (const content of ["", "#[test] fn fails() {panic!()}"]) {
      writeFileSync(file,content);
      git(root,"add","board");
      assert.equal((await run()).passed,false);
    }
    assert.ok(!existsSync(join(root,"board","target")));
  } finally { rmSync(root,{recursive:true,force:true}); }
});

it("limits worker edits to unambiguous source changes and operator-installed references", async () => {
  const { validScope, applyEdits, sourceExcerpt } = await import("./repository-worker.ts");
  const { loadWorkTools, toolContext } = await import("./work-tools.ts");
  const dir = mkdtempSync(join(tmpdir(), "bench-scope-"));
  try {
    initWorkspace(dir, "Example");
    const scope = {paths:["feature.js"], suite:"node" as const};
    for (const path of ["../feature.js", ".git/config", "credentials.ts", ".env", "bench-projects/draft.md"])
      assert.equal(validScope([path], "node"), false);
    assert.throws(() => sourceExcerpt(dir, scope, "feature", 8), /context/);
    writeFileSync(join(dir, "feature.js"), "one one");
    git(dir, "add", "feature.js");
    const edit = { path: "feature.js", find: "one", replace: "two" };
    assert.throws(() => applyEdits(dir, scope, [edit]), /unique/);
    assert.throws(() => applyEdits(dir, scope, [{ ...edit, path: "other.js" }]), /scope/);
    (await import("node:fs")).symlinkSync("feature.js", join(dir,"alias.js"));
    assert.throws(() => applyEdits(dir, {...scope, paths:["alias.js"]}, [{...edit,path:"alias.js"}]), /Links/);
    assert.equal(readFileSync(join(dir, "feature.js"), "utf8"), "one one");
    mkdirSync(join(dir, ".bench-tools"));
    writeFileSync(join(dir, ".bench-tools", "mcp.json"), JSON.stringify({
      mcpServers: { "anvil-rs": { command:"anvil-rs", transport:"stdio", tools:["submit"] } },
    }));
    assert.throws(() => loadWorkTools(dir), /Unsupported MCP/);
    const refs = toolContext([{ id:"skill:sample", text:"é".repeat(2000) }], ["skill:sample"], 4096, "", "");
    assert.equal(refs.usage[0].bytes, Buffer.byteLength(refs.text));
    assert.ok(refs.usage[0].bytes <= 4096 / 5);
  } finally { rmSync(dir, {recursive:true, force:true}); }
});
