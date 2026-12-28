// Only the embedding single-owner host can opt in. Guest daemons never see this catalog.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { existsSync, lstatSync, realpathSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { isAbsolute, join, resolve, sep } from "node:path";

const run = promisify(execFile);
export type WorkbenchOptions = { home: string; origin: string };
type Entry = { id: string; repo_root: string; state_dir: string; native_writer: boolean; label: string; source: string; opened_at: string };
type Receipts = Record<string, { label: string; registration: string; openedAt?: string }>;
type Target = { directory: string; label: string };

export function createWorkbench(binary: string, root: string, config: WorkbenchOptions) {
  const url = new URL(config.origin);
  const base = resolve(root) + sep;
  if (url.origin !== config.origin || !(url.protocol === "https:" ||
      (url.protocol === "http:" && url.hostname === "127.0.0.1")) ||
      !isAbsolute(config.home) || (resolve(config.home) + sep).startsWith(base))
    throw new Error("Configure a separate Anvil home and a trusted Workbench origin.");

  async function web(signal: AbortSignal, ...args: string[]) {
    const { stdout } = await run(binary, ["--json", "web", ...args], {
      cwd: root, timeout: 5000, encoding: "utf8", signal,
      env: { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: root, ANVIL_RS_HOME: config.home,
        GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" },
    });
    const result = JSON.parse(stdout);
    if (!result.ok) throw new Error("Anvil Web catalog unavailable.");
    return result.data;
  }

  let linked = new Map<string, string>();
  // The CLI also manages unrelated manually enrolled repositories. A label or
  // a parent path is never authority to remove one.
  const receipts = join(root, ".bench-workbench.json");
  // Keep one entry per main checkout. PRD and worker worktrees share its state.
  function readReceipts(): Receipts {
    if (!existsSync(receipts)) return {};
    try {
      const saved = JSON.parse(readFileSync(receipts, "utf8"));
      if (saved && typeof saved === "object" && !Array.isArray(saved)) return saved;
    } catch { /* Never infer ownership from a broken receipt. */ }
    console.warn("Unreadable Anvil Web receipts. Skipping cleanup of existing entries.");
    return {};
  }
  function saveReceipts(owned: Receipts) {
    const temp = receipts + "." + randomUUID();
    try {
      writeFileSync(temp, JSON.stringify(owned), {mode:0o600, flag:"wx", flush:true});
      renameSync(temp, receipts);
    } finally {
      rmSync(temp, {force:true});
    }
  }
  // The catalog reuses IDs for the same path. A one-time
  // registration code in the CLI label can identify an interrupted enrollment.
  function matches(receipt: Receipts[string] | undefined, entry: Entry) {
    return !!receipt && /^[a-f0-9]{12}$/.test(receipt.registration) &&
      entry.label === receipt.label + " · " + receipt.registration && !!entry.opened_at &&
      (!receipt.openedAt || receipt.openedAt === entry.opened_at);
  }
  async function reconcile(targets: Target[], signal: AbortSignal) {
    const next = new Map<string,string>();
    const existing: Entry[] = (await web(signal, "list")).repositories;
    const owned = readReceipts();
    const wanted = new Set(targets.map(t => t.directory));
    for (const entry of existing) {
      const dir = entry.repo_root;
      const receipt = owned[dir];
      if (!matches(receipt, entry) ||
          !dir.startsWith(base) || !entry.label.startsWith("Bench · ") || entry.source !== "config" ||
          entry.native_writer || entry.state_dir !== join(dir, ".anvil-rs")) continue;
      try {
        if (!receipt.openedAt) {
          receipt.openedAt = entry.opened_at;
          saveReceipts(owned);
        }
        if (wanted.has(dir) && lstatSync(join(dir, ".anvil-rs/state.db"), {throwIfNoEntry:false})?.isFile()) continue;
        await web(signal, "unenroll", entry.id);
        delete owned[dir];
        saveReceipts(owned);
      } catch {
        if (!signal.aborted) console.warn("Could not clean up an Anvil Web entry. Retrying automatically.");
      }
    }
    for (const { directory, label } of targets) {
      try {
        const state = join(directory, ".anvil-rs");
        if (!directory.startsWith(base) || realpathSync(state) !== state ||
            !lstatSync(join(state, "state.db")).isFile() || !lstatSync(join(directory, ".git")).isDirectory()) continue;
        let entry = existing.find(e => e.repo_root === directory);
        if (!entry) {
          const registration = randomUUID().slice(-12);
          const receipt = owned[directory] = { label, registration };
          saveReceipts(owned);
          try {
            entry = (await web(signal, "enroll", directory, "--read-only", "--label", label + " · " + registration)).repository as Entry;
          } catch {
            // A lost reply does not prove that the CLI failed. Recover by
            // listing again, or leave the intent for startup on shutdown.
            if (signal.aborted) return;
            const after: Entry[] = (await web(signal, "list")).repositories;
            entry = after.find(e => e.repo_root === directory && matches(receipt, e));
          }
          if (!entry || !matches(receipt, entry)) {
            delete owned[directory];
            saveReceipts(owned);
            continue;
          }
          owned[directory].openedAt = entry.opened_at;
          saveReceipts(owned);
        }
        if (entry.repo_root === directory && entry.state_dir === state && !entry.native_writer)
          next.set(directory, entry.label);
      } catch {
        // A missing repository or full catalog should not disable chat or other projects.
      }
    }
    linked = next;
  }
  function link(directory: string, indexing: boolean) {
    const label = linked.get(directory);
    if (label) return { origin: url.origin, label };
    return indexing ? { pending: true } : { error: "Anvil Web unavailable. Retrying automatically." };
  }
  return { reconcile, link, unavailable: () => linked.clear() };
}
