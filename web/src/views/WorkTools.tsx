import { useEffect, useRef, useState } from "react";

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
  const percent = (bytes: number) => (100 * bytes / context).toFixed(1) + "%";
  const heading = (preview ? "Tool limit" : "Tool context") + " · " + percent(total) + " of " + context.toLocaleString();
  return <div className="tool-meter">
    <strong>{heading}</strong>
    <div className="tool-stack" role="img" aria-label={heading}>
      {usage.map(({id, bytes}, index) => <span key={id} title={label(id) + " · " + percent(bytes)}
        style={{width:percent(bytes),backgroundColor:colors[index % colors.length]}} />)}
    </div>
    {usage.map(({id, bytes}, index) => <div key={id} className="tool-key">
      <i style={{backgroundColor:colors[index % colors.length]}} />
      <span>{label(id)}</span><span>{bytes.toLocaleString()} B · {percent(bytes)}</span>
    </div>)}
    <small>{preview ? "Maximum per turn" : "Included in the last prompt"} · Bench reserves one token per UTF-8 byte. Actual token use varies.</small>
  </div>;
}

export function ToolPicker({ catalog, selected, context, workers = false }: {
  catalog?: string[]; selected?: string[]; context?: number; workers?: boolean;
}) {
  const [ids, setIds] = useState(selected ?? []);
  const [size, setSize] = useState(context ?? 8192);
  const group = useRef<HTMLFieldSetElement>(null);
  useEffect(() => {
    const field = group.current?.form?.elements.namedItem(workers ? "context" : "contextTokens");
    if (!(field instanceof HTMLInputElement)) return;
    const update = () => setSize(field.valueAsNumber || 0);
    field.addEventListener("input", update);
    return () => field.removeEventListener("input", update);
  }, [workers]);
  if (!catalog?.length) return null;
  const bytes = Math.floor(Math.min(3072, size / 5) / Math.max(1, ids.length));
  return <fieldset ref={group} className="agent-limits tool-picker">
    <legend>{workers ? "Tools the coordinator can assign" : "Work tools"}</legend>
    <input type="hidden" name="toolCatalog" value="loaded" />
    {catalog.map(id => <label key={id}>
      <input type="checkbox" name="workTools" value={id} checked={ids.includes(id)}
        onChange={event=>setIds(event.target.checked ? [...ids,id] : ids.filter(key=>key !== id))} />
      {label(id)}
    </label>)}
    <ToolMeter usage={ids.map(id => ({id,bytes}))} context={size} preview />
    {ids.length > 0 && bytes < 160 && <small>Increase the context window or select fewer tools.</small>}
  </fieldset>;
}
