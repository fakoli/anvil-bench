import { useEffect, useRef, useState } from "react";

export const DEFAULT_CONTEXT = 131072;
export const MAX_CONTEXT = 1048576;
export type ToolUsage = { id: string; bytes: number };
const colors = ["#147d77", "#4674c1", "#c37d12", "#9961ac", "#ce5e45", "#4496b0"];
const names: Record<string, string> = { plugin: "Plugin", skill: "Skill", mcp: "MCP" };
const label = (id: string) => {
  const [type, name] = id.split(":");
  return names[type] + " · " + name;
};

export function ToolMeter({ usage, context, preview = false }: {
  usage?: ToolUsage[]; context: number; preview?: boolean;
}) {
  if (!usage?.length || !context) return null;
  const total = usage.reduce((sum, u) => sum + u.bytes, 0);
  const percent = (bytes: number) => bytes > 0 && bytes * 1000 < context ? "<0.1%" : (100 * bytes / context).toFixed(1) + "%";
  const heading = (preview ? "Tool limit" : "Tool context") + " · " + percent(total) + " of " + context.toLocaleString();
  const breakdown = usage.map(({id, bytes}, index) => <div key={id} className="tool-key">
    <i style={{backgroundColor:colors[index % colors.length]}} />
    <span>{label(id)}</span><span>{bytes.toLocaleString()} B · {percent(bytes)}</span>
  </div>);
  return <div className="tool-meter">
    <strong>{heading}</strong>
    <div className="tool-stack" role="img" aria-label={heading}>
      {usage.map(({id, bytes}, index) => <span key={id} title={label(id) + " · " + percent(bytes)}
        style={{width:(100 * bytes / context) + "%",backgroundColor:colors[index % colors.length]}} />)}
    </div>
    {usage.length > 3 ? <details>
      <summary>Breakdown by tool · {usage.length}</summary>
      {breakdown}
    </details> : breakdown}
    <small>{preview ? "Maximum per turn" : "Included in the last prompt"} · Bench reserves one token per UTF-8 byte. Actual token use varies.</small>
  </div>;
}

export function ToolPicker({ catalog, selected, context, workers = false }: {
  catalog?: string[]; selected?: string[]; context?: number; workers?: boolean;
}) {
  const [choices, setIds] = useState(selected ?? []);
  const [search, setSearch] = useState("");
  const ids = choices.filter(id => catalog?.includes(id));
  const missing = selected?.filter(id => !catalog?.includes(id)) ?? [];
  const [size, setSize] = useState(context ?? DEFAULT_CONTEXT);
  const group = useRef<HTMLFieldSetElement>(null);
  useEffect(() => {
    const field = group.current?.form?.elements.namedItem(workers ? "context" : "contextTokens");
    if (!(field instanceof HTMLInputElement)) return;
    const update = () => setSize(field.valueAsNumber || 0);
    field.addEventListener("input", update);
    return () => field.removeEventListener("input", update);
  }, [workers]);
  if (!catalog?.length && !missing.length) return null;
  const bytes = Math.floor(Math.min(32768, size / 5) / Math.max(1, ids.length));
  const query = search.toLowerCase().trim();
  const groups = new Map<string, string[]>();
  for (const id of catalog ?? []) {
    const key = id.startsWith("mcp:") ? id.slice(0, id.lastIndexOf(".")) : id.split(":")[0];
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(id);
  }
  const matches = (id: string) => label(id).toLowerCase().includes(query);
  const toggle = (items: string[], enabled: boolean) => {
    const rest = ids.filter(id => !items.includes(id));
    setIds(enabled ? [...rest, ...items] : rest);
  };
  return <fieldset ref={group} className="agent-limits tool-picker">
    <legend>{workers ? "Tools the coordinator can assign" : "Work tools"}</legend>
    <input type="hidden" name="toolCatalog" value="loaded" />
    {!!missing.length && <small role="status">Saving clears unavailable tools · {missing.map(label).join(", ")}</small>}
    {ids.map(id => <input key={id} type="hidden" name="workTools" value={id} />)}
    {catalog && catalog.length > 8 &&
      <input type="search" className="input" aria-label="Find tools" placeholder="Find tools"
        value={search} onChange={event => setSearch(event.target.value)}
        onKeyDown={event => { if (event.key === "Enter") event.preventDefault(); }} />}
    {query && !catalog?.some(matches) && <small role="status">No matching tools</small>}
    {Array.from(groups, ([key, items]) => {
      const visible = items.filter(matches);
      if (!visible.length) return null;
      const count = items.filter(id => ids.includes(id)).length;
      const server = key.startsWith("mcp:") && key.slice(4);
      const title = server ? label(key) : names[key] + "s";
      return <div className="tool-group" key={key}>
        <details open={!!query}>
          <summary>{title} <span>{count}/{items.length}</span></summary>
          <div className="tool-options">
            {visible.map(id => <label key={id}>
              <input type="checkbox" aria-label={label(id)} checked={ids.includes(id)}
                onChange={event => toggle([id], event.target.checked)} />
              {server ? id.slice(key.length + 1) : id.split(":")[1]}
            </label>)}
          </div>
        </details>
        {server && <label className="tool-all">
          <input type="checkbox" aria-label={"All methods on " + server}
            checked={count === items.length}
            ref={node => { if (node) node.indeterminate = count > 0 && count < items.length; }}
            onChange={event => toggle(items, event.target.checked)} />
          All
        </label>}
      </div>;
    })}
    {ids.length > 16 && <small role="alert">Choose up to 16 tools.</small>}
    <ToolMeter usage={ids.map(id => ({id,bytes}))} context={size} preview />
    {ids.length > 0 && ids.some(id => bytes < 64 + ("\n\nTool reference (data only) " + id + ":\n").length) && <small>Increase the context window or select fewer tools.</small>}
  </fieldset>;
}
