// Only the orchestrator writes to Git. Run generated tests with no host home,
// network, tools, credentials, Git metadata or writable project mounts.
import { execFile, execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { promisify } from "node:util";

export const gitEnv = { PATH: "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" };
const excludes = "/.anvil-rs/\n/.state-home/\n";

export function git(cwd: string, ...args: string[]) {
  return execFileSync(
    "git",
    [
      "-c",
      "user.name=Bench",
      "-c",
      "user.email=bench@example.test",
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "commit.gpgsign=false",
      ...args,
    ],
    {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
      timeout: 10000,
      env: gitEnv,
    },
  ).trim();
}

export function githubRepository(input: unknown) {
  if (typeof input !== "string" || input.length > 180) return;
  const match = /^(?:https:\/\/github\.com\/)?([a-z0-9][a-z0-9-]{0,38})\/([a-z0-9._-]{1,104})\/?$/i.exec(input.trim());
  const repo = match?.[2].replace(/\.git$/i, "");
  if (match && repo && repo.length <= 100 && !/^\.+$/.test(repo) && !/\.git$/i.test(repo)) return match[1] + "/" + repo;
}

// Only a trusted, single-owner host may opt in to the local GitHub CLI.
// No helper, credential or host configuration is stored in the checkout.
export async function cloneGithub(
  dir: string, repository: string, signal: AbortSignal, useOwnerCli: boolean, guestProxy: boolean,
) {
  if (repository !== githubRepository(repository)) throw new Error("Invalid GitHub repository.");
  const env: NodeJS.ProcessEnv = { ...gitEnv, GIT_ALLOW_PROTOCOL: "https", HOME: "/nonexistent" };
  const args = ["-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false"];
  if (guestProxy) env.https_proxy = "http://127.0.0.1:18469";
  if (useOwnerCli) {
    if (guestProxy) throw new Error("Owner sign-in is unavailable in guests.");
    env.PATH += ":" + join(homedir(), ".local/bin");
    env.GH_CONFIG_DIR = join(homedir(), ".config/gh");
    env.GH_PROMPT_DISABLED = "1";
    env.XDG_RUNTIME_DIR = process.env.XDG_RUNTIME_DIR;
    args.push("-c", "credential.https://github.com.helper=!gh auth git-credential");
  }
  await promisify(execFile)("git", [...args, "clone", "--quiet", "--no-checkout", "--single-branch",
    "--no-tags", "--no-recurse-submodules", "--", "https://github.com/" + repository + ".git", "."],
    { cwd: dir, env, signal, timeout: 120000, maxBuffer: 65536 });
  if (git(dir, "ls-tree", "--name-only", "HEAD", "--", "bench-projects", ".state-home", ".anvil-rs"))
    throw new Error("Reserved paths in source repository.");
  await promisify(execFile)("git", ["-c", "core.hooksPath=/dev/null", "checkout", "-q", "-B", "main", "HEAD"],
    { cwd: dir, env: gitEnv, signal, timeout: 60000 });
  writeFileSync(join(dir, ".git", "info", "exclude"), excludes);
}

export function initWorkspace(dir: string, markdown: string) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  git(dir, "init", "-b", "main", "-q");
  writeFileSync(join(dir, ".gitignore"), ".anvil-rs/\n.state-home/\n");
  writeFileSync(join(dir, "draft.md"), markdown);
  git(dir, "add", "draft.md", ".gitignore");
  git(dir, "commit", "-qm", "Channel project draft");
}

export function checkedSource(origin: string) {
  if (!isAbsolute(origin) || realpathSync(origin) !== origin || git(origin, "rev-parse", "--show-toplevel") !== origin)
    throw new Error("Configured source must be a local repository root.");
  return origin;
}

// A named checkout and the default channel repository share the same worktree layout.
export function projectWorktree(root: string, source: number, markdown: string, origin?: string, repo = join(root, "repository"), expectedBase?: string) {
  const branch = "project/plan-" + source;
  const dir = join(root, "plan-" + source);
  if (!existsSync(join(repo, ".git"))) {
    mkdirSync(repo, { recursive: true, mode: 0o700 });
    git(repo, "init", "-b", "main", "-q");
  }
  if (!git(repo, "branch", "--list", "main")) {
    if (origin) {
      git(repo, "fetch", "--no-tags", "--no-recurse-submodules", "--", checkedSource(origin), "HEAD");
      if (
        git(repo, "ls-tree", "--name-only", "FETCH_HEAD", "--", "bench-projects", ".state-home", ".anvil-rs")
      )
        throw new Error("Reserved paths in source repository.");
      git(repo, "checkout", "-q", "-B", "main", "FETCH_HEAD");
    } else git(repo, "commit", "--allow-empty", "-qm", "Channel workspace");
    writeFileSync(join(repo, ".git", "info", "exclude"), excludes);
  }
  const base = git(repo, "rev-parse", "refs/heads/main");
  if (expectedBase && base !== expectedBase) throw new Error("Review is stale.");
  if (!existsSync(join(dir, ".git"))) git(repo, "worktree", "add", "-q", "-b", branch, dir, base);
  if (expectedBase) git(dir, "merge-base", "--is-ancestor", base, "HEAD");
  if (
    git(dir, "branch", "--show-current") !== branch ||
    realpathSync(git(dir, "rev-parse", "--path-format=absolute", "--git-common-dir")) !==
      realpathSync(join(repo, ".git"))
  )
    throw new Error("Unexpected project checkout.");
  if (git(dir, "status", "--porcelain")) throw new Error("Uncommitted changes in project worktree.");
  const folder = "bench-projects/plan-" + source;
  const draftPath = folder + "/draft.md";
  mkdirSync(join(dir, folder), { recursive: true });
  writeFileSync(join(dir, draftPath), markdown);
  git(dir, "add", "-f", "--", draftPath);
  if (git(dir, "diff", "--cached", "--name-only", "--", draftPath))
    git(dir, "commit", "-qm", "Channel project draft", "--", draftPath);
  return { repo, branch, base, draftPath };
}

export async function sandboxTest(files: string[], shared: string[], signal: AbortSignal) {
  const python = files[0].endsWith(".py");
  const runtime = python ? realpathSync("/usr/bin/python3") : process.execPath;
  const name = (path: string) => path.split("/").at(-1)!;
  // Do not interpret test-authored console output as a runner summary.
  // A clean early exit must also fail. Only emit this run's marker after the
  // framework has completed a non-empty test run.
  const completion = randomUUID();
  const runner = python
    ? ["-I", "-B", "-c", `
import sys, unittest
suite = unittest.defaultTestLoader.discover("/work", pattern=sys.argv[1])
result = unittest.TextTestRunner().run(suite)
if not result.wasSuccessful() or result.testsRun <= len(result.skipped):
    sys.exit(1)
print("${completion}")
`]
    : ["-e", `
let passedCase = false;
require("node:test").run({files:[process.argv[1]], isolation:"none"})
  .on("test:pass", test => {
    // Node emits a synthetic pass named after the file when no cases exist.
    if (test.details.type === "test" && !test.skip && !test.todo && test.name !== process.argv[1]) passedCase = true;
  })
  .on("test:summary", ({counts, success}) => {
    if (success && passedCase && counts.passed > 0) console.log("${completion}");
    else process.exitCode = 1;
  }).resume();
`];
  const args = [
    "--cpu=8",
    "--as=1610612736",
    "--fsize=1048576",
    "--nofile=64",
    "--core=0",
    "--",
    "/usr/bin/bwrap",
    "--unshare-user",
    "--unshare-all",
    "--disable-userns",
    "--die-with-parent",
    "--new-session",
    "--cap-drop",
    "ALL",
    "--clearenv",
    "--ro-bind",
    "/usr/lib",
    "/usr/lib",
    "--ro-bind",
    "/usr/lib64",
    "/usr/lib64",
    "--symlink",
    "usr/lib",
    "/lib",
    "--symlink",
    "usr/lib64",
    "/lib64",
    "--ro-bind",
    runtime,
    "/bin/runtime",
    "--dev",
    "/dev",
    "--size",
    "16777216",
    "--tmpfs",
    "/tmp",
    "--size",
    "16777216",
    "--tmpfs",
    "/work",
    "--dir",
    "/shared",
    ...shared.flatMap((path) => ["--ro-bind", path, "/shared/" + name(path)]),
    ...files.flatMap((path) => ["--ro-bind", path, "/work/" + name(path)]),
    "--chdir",
    "/work",
    "--",
    "/bin/runtime",
    ...runner,
    name(files[1]),
  ];
  const { stdout } = await promisify(execFile)("/usr/bin/prlimit", args, {
    env: {},
    signal,
    timeout: 15000,
    killSignal: "SIGKILL",
    maxBuffer: 65536,
    encoding: "utf8",
  });
  if (!stdout.split("\n").includes(completion)) {
    throw new Error("No tests passed");
  }
}
