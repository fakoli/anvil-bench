// Only the orchestrator writes to Git. Run generated tests with no host home,
// network, tools, credentials, Git metadata or writable project mounts.
import { execFile, execFileSync } from "node:child_process";
import { existsSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { promisify } from "node:util";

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
      env: { PATH: "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" },
    },
  ).trim();
}

export function initWorkspace(dir: string, markdown: string) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  git(dir, "init", "-b", "main", "-q");
  writeFileSync(join(dir, ".gitignore"), ".anvil-rs/\n.state-home/\n");
  writeFileSync(join(dir, "draft.md"), markdown);
  git(dir, "add", "draft.md", ".gitignore");
  git(dir, "commit", "-qm", "Channel project draft");
}

// Only the operator can select a source checkout. Import its committed HEAD
// once into a private channel repository. Never modify or push to the source.
export function projectWorktree(root: string, source: number, markdown: string, origin?: string) {
  const repo = join(root, "repository");
  const branch = "project/plan-" + source;
  const dir = join(root, "plan-" + source);
  if (!existsSync(join(repo, ".git"))) {
    mkdirSync(repo, { recursive: true, mode: 0o700 });
    git(repo, "init", "-b", "main", "-q");
  }
  if (!git(repo, "branch", "--list", "main")) {
    if (origin) {
      if (
        !isAbsolute(origin) ||
        realpathSync(origin) !== origin ||
        git(origin, "rev-parse", "--show-toplevel") !== origin
      )
        throw new Error("Configured source must be a local repository root.");
      git(repo, "fetch", "--no-tags", "--no-recurse-submodules", "--", origin, "HEAD");
      if (
        git(repo, "ls-tree", "--name-only", "FETCH_HEAD", "--", "bench-projects", ".state-home", ".anvil-rs")
      )
        throw new Error("Reserved paths in source repository.");
      git(repo, "checkout", "-q", "-B", "main", "FETCH_HEAD");
    } else git(repo, "commit", "--allow-empty", "-qm", "Channel workspace");
    writeFileSync(join(repo, ".git", "info", "exclude"), "/.anvil-rs/\n/.state-home/\n");
  }
  if (!existsSync(join(dir, ".git"))) git(repo, "worktree", "add", "-q", "-b", branch, dir, "main");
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
  return { repo, branch, base: git(repo, "rev-parse", "main"), draftPath };
}

export async function sandboxTest(files: string[], shared: string[], signal: AbortSignal) {
  const python = files[0].endsWith(".py");
  const runtime = python ? realpathSync("/usr/bin/python3") : process.execPath;
  const name = (path: string) => path.split("/").at(-1)!;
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
    ...(python
      ? ["-B", "-s", "-E", "-m", "unittest", "-v", name(files[1])]
      : ["--test", "--test-isolation=none", "--test-reporter=tap", name(files[1])]),
  ];
  const { stdout, stderr } = await promisify(execFile)("/usr/bin/prlimit", args, {
    env: {},
    signal,
    timeout: 15000,
    killSignal: "SIGKILL",
    maxBuffer: 65536,
    encoding: "utf8",
  });
  if (!(python ? /Ran [1-9]\d* tests? in / : /# pass [1-9]\d*/).test(stdout + stderr)) {
    throw new Error("No tests passed");
  }
}
