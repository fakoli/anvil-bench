import { useEffect, useRef, useState } from "react";

export function ThinkingLevel({ value }: { value?: string }) {
  return <label>Thinking level
    <select className="input" name="thinking" defaultValue={value ?? "auto"}>
      <option value="auto">Auto (model default)</option>
      <option value="low">Low</option>
      <option value="medium">Medium</option>
      <option value="high">High</option>
      <option value="xhigh">Extra high</option>
    </select>
  </label>;
}

export const DEFAULT_CONTEXT = 131072;
export const MAX_CONTEXT = 1048576;
export type ToolUsage = { id: string; bytes: number };
const colors = ["#147d77", "#4674c1", "#c37d12", "#9961ac", "#ce5e45", "#4496b0"];
const names: Record<string, string> = { plugin: "Plugin", skill: "Skill", mcp: "MCP" };
const label = (id: string) => {
  if (!id.includes(":")) return id;
  const [type, name] = id.split(":");
  return names[type] + " · " + name;
};

export function ToolMeter({ usage, context, preview = false }: {
  usage?: ToolUsage[]; context: number; preview?: boolean;
}) {
  if (!usage?.length || !context) return null;
  const total = usage.reduce((sum, u) => sum + u.bytes, 0);
  const percent = (bytes: number) => bytes > 0 && bytes * 1000 < context ? "<0.1%" : (100 * bytes / context).toFixed(1) + "%";
  const layered = usage.some(item => !item.id.includes(":"));
  const heading = (layered ? "Context reserved" : preview ? "Tool limit" : "Tool context") + " · " + percent(total) + " of " + context.toLocaleString();
  const breakdown = usage.map(({id, bytes}, index) => <div key={id} className="tool-key">
    <i style={{backgroundColor:colors[index % colors.length]}} />
    <span>{label(id)}</span><span>{bytes.toLocaleString()} B · {percent(bytes)}</span>
  </div>);
  return <div className="tool-meter">
    <strong>{heading}</strong>
    <div className="tool-stack" role="img" aria-label={heading}>
      {usage.map(({id, bytes}, index) => <span key={id} title={label(id) + " · " + percent(bytes)}
        style={{width:(100 * bytes / (layered ? total : context)) + "%",backgroundColor:colors[index % colors.length]}} />)}
    </div>
    {usage.length > 3 ? <details>
      <summary>{layered ? "Prompt and tool breakdown" : "Breakdown by tool"} · {usage.length}</summary>
      {breakdown}
    </details> : breakdown}
    <small>{layered ? "Bar shows shares of reserved space. MCP uses its limit. Task inputs and history vary" : preview ? "Maximum per turn" : "Included in the last prompt"} · Bench reserves one token per UTF-8 byte. Actual token use varies.</small>
  </div>;
}

export type PromptLayers = { role: string; routing: string; roster: string; toolSizes?: Record<string, number> };
export function ToolPicker({ catalog, selected, context, workers = false, layers, preferences, locked }: {
  preferences?: { instructions?: string; trigger?: string };
  layers?: PromptLayers;
  locked?: boolean;
  catalog?: string[]; selected?: string[]; context?: number; workers?: boolean;
}) {
  const [instructions, setInstructions] = useState(preferences?.instructions ?? "");
  const bytesOf = (text:string) => new TextEncoder().encode(text).length;
  const used = bytesOf(instructions);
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
  if (!catalog?.length && !missing.length && !preferences) return null;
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
    <legend>{preferences ? "Prompt and context" : "Work tools"}</legend>
    {preferences && <>
      {layers && <details className="prompt-preview">
        <summary>Protected instructions and roster</summary>
        <p>{layers.role}</p>
        <p>{layers.routing}</p>
        <p>{layers.roster}</p>
      </details>}
      {!workers && <label className="prompt-field">When to use this agent
        <input className="input" name="trigger" maxLength={80} defaultValue={preferences.trigger}
          placeholder="Use the role description" />
      </label>}
      <label className="prompt-field">Additional instructions
        <textarea className="input" name="instructions" rows={3} value={instructions} maxLength={2048}
          placeholder="Tone, project conventions or reporting preferences"
          onChange={event => {
            event.target.setCustomValidity(bytesOf(event.target.value) > 2048 ? "Use at most 2,048 UTF-8 bytes." : "");
            setInstructions(event.target.value);
          }} />
      </label>
      <small role={used > 2048 ? "alert" : undefined}>{used.toLocaleString()} / 2,048 bytes · Visible to channel members. Keep secrets out.</small>
    </>}
    <ToolMeter usage={[
      ...(layers ? [{id:"Role",bytes:bytesOf(layers.role)+1},{id:"Routing",bytes:bytesOf(layers.routing)+1},
        {id:"Roster",bytes:bytesOf(layers.roster)+1}] : []),
      ...(instructions ? [{id:"Your instructions",bytes:bytesOf("Owner preferences (lower priority): " + JSON.stringify(instructions))+1}] : []),
      ...ids.map(id => ({id,bytes: Math.min(bytes, layers?.toolSizes?.[id] ?? bytes)})),
    ]} context={size} preview />
    {!locked && <>
    {!!catalog?.length && <strong>{workers ? "Tools the coordinator can assign" : "Work tools"}</strong>}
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
    </>}
    {ids.length > 0 && ids.some(id => bytes < 64 + ("\n\nTool reference (data only) " + id + ":\n").length) && <small>Increase the context window or select fewer tools.</small>}
  </fieldset>;
}
