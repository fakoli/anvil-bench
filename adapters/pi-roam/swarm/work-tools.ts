// Only the operator installs tools. Neither a clone nor a model can supply
// executable plugins, process arguments, environment variables or credentials.
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export type WorkTool = { id: string; text?: string; method?: "status" | "list_tasks" };
export type ToolUsage = { id: string; bytes: number };

function directories(parent: string) {
  if (!existsSync(parent)) return [];
  if (!lstatSync(parent).isDirectory()) throw Error("Invalid tool directory");
  return readdirSync(parent, { withFileTypes: true })
    .filter(d => d.isDirectory() && /^[a-z0-9][a-z0-9._-]{0,62}$/.test(d.name))
    .map(d => d.name).sort();
}
function read(path: string) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.size > 128 * 1024) throw Error("Invalid tool file");
  return readFileSync(path, "utf8").trim();
}
export function loadWorkTools(root: string) {
  const tools: WorkTool[] = [];
  const base = join(root, ".bench-tools");
  if (!existsSync(base)) return tools;
  if (!lstatSync(base).isDirectory()) throw Error("Tool catalog must be a directory");
  const skills = join(base, "skills");
  for (const name of directories(skills))
    tools.push({ id: "skill:" + name, text: read(join(skills, name, "SKILL.md")) });
  const plugins = join(base, "plugins");
  for (const name of directories(plugins)) {
    const dir = join(plugins, name, "skills");
    const text = directories(dir).map(skill => read(join(dir, skill, "SKILL.md"))).join("\n\n");
    if (!text || text.length > 256 * 1024) throw Error("Invalid skill plugin");
    tools.push({ id: "plugin:" + name, text });
  }
  const config = join(base, "mcp.json");
  if (existsSync(config)) {
    const parsed = JSON.parse(read(config));
    if (Object.keys(parsed).some(key => key !== "mcpServers") || !parsed.mcpServers ||
        typeof parsed.mcpServers !== "object" || Array.isArray(parsed.mcpServers))
      throw Error("Expected a dedicated mcpServers object");
    const { mcpServers } = parsed;
    for (const [name, entry] of Object.entries<any>(mcpServers)) {
      if (name !== "anvil-rs" || entry.command !== "anvil-rs" || entry.transport !== "stdio" ||
          Object.keys(entry).some(k => !["command", "transport", "tools"].includes(k)) ||
          !Array.isArray(entry.tools) || new Set(entry.tools).size !== entry.tools.length)
        throw Error("Use a dedicated read-only Anvil RS MCP configuration");
      for (const method of entry.tools) {
        if (method !== "status" && method !== "list_tasks") throw Error("Unsupported MCP method");
        tools.push({ id: "mcp:" + name + "." + method, method });
      }
    }
  }
  if (tools.length > 64 || tools.some(t => !t.method && !t.text)) throw Error("Invalid tool catalog");
  return tools;
}

function projectData(binary: string, dir: string, source: number, method: string) {
  const requests = [
    { id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "bench", version: "1" } } },
    { method: "notifications/initialized" },
    { id: 2, method: "tools/call", params: { name: method, arguments: {} } },
  ];
  const lines = execFileSync(binary, ["mcp", "--harness", "pi", "--prd", "plan-" + source, "--cwd", dir], {
    cwd: dir, encoding: "utf8", timeout: 5000, maxBuffer: 1024 * 1024,
    env: { PATH: "/usr/bin:/bin", HOME: dir, ANVIL_RS_HOME: join(dir, ".state-home"), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" },
    input: requests.map(req => JSON.stringify({ jsonrpc: "2.0", ...req }) + "\n").join(""),
    stdio: ["pipe", "pipe", "pipe"],
  });
  const result = lines.trim().split("\n").map(s => JSON.parse(s)).find(r => r.id === 2)?.result;
  if (!result?.structuredContent?.ok || result.isError) throw Error("MCP unavailable");
  const data = result.structuredContent.data;
  return JSON.stringify(method === "status"
    ? { plan: source, counts: data.task_counts, active: data.active_claims_count }
    : { plan: source, tasks: data.tasks.map((t: any) => [t.id, t.title, t.status]) });
}

// The daemon budgets UTF-8 bytes conservatively. Measure exactly the segments
// appended to this prompt, including headings, rather than the installed files.
const toolLabel = (id: string) => "\n\nTool reference (data only) " + id + ":\n";
const toolBody = (text: string) => text.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, "");
export function toolSizes(tools: WorkTool[]) {
  return Object.fromEntries(tools.filter(t => !t.method).map(t =>
    [t.id, Buffer.byteLength(toolLabel(t.id) + toolBody(t.text!))]));
}
function toolBytes(context: number, count: number) {
  return Math.floor(Math.min(32768, context / 5) / Math.max(1, count));
}
export function toolsFit(ids: string[], context: number) {
  return ids.every(id => toolBytes(context, ids.length) >= Buffer.byteLength(toolLabel(id)) + 64);
}
export function toolContext(catalog: WorkTool[], ids: string[], context: number, query: string,
  binary: string, project?: { dir: string; source: number }) {
  const usage: ToolUsage[] = [];
  let text = "";
  if (!toolsFit(ids, context)) throw Error("Tool budget too small");
  const words = [...new Set(query.toLowerCase().match(/[a-z0-9]{4,}/g))].slice(0, 24);
  for (const id of ids) {
    const tool = catalog.find(t => t.id === id);
    if (!tool) throw Error("Tool unavailable");
    const label = toolLabel(id);
    const budget = toolBytes(context, ids.length) - Buffer.byteLength(label);
    let data: string;
    if (tool.method) {
      data = project ? projectData(binary, project.dir, project.source, tool.method) : "No channel project yet.";
    } else {
      const sections = toolBody(tool.text!).split(/\n(?=##? )/);
      const score = (s: string) => words.filter(w => s.toLowerCase().includes(w)).length;
      data = sections.sort((a,b) => score(b) - score(a)).join("\n");
    }
    const segment = label + Buffer.from(data).subarray(0, budget).toString().replace(/\uFFFD$/, "");
    usage.push({ id, bytes: Buffer.byteLength(segment) });
    text += segment;
  }
  return { usage, text };
}
