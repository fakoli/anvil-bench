import { useId, useState, type RefObject } from "react";
import { ChatMarkdown } from "./ChatMarkdown";

const formats = [
  ["Bold", "**", <strong>B</strong>], ["Italic", "*", <em>I</em>], ["Strikethrough", "~~", <s>S</s>],
  ["Bulleted list", "- ", "• ≡"], ["Numbered list", "1. ", "1."], ["Quote", "> ", "❝"],
  ["Inline code", "`", "<>"], ["Code block", "```", "{ }"],
] as const;

type Props = {
  input: RefObject<HTMLTextAreaElement | null>;
  value: string;
  change: (value: string) => void;
  disabled: boolean;
};

export function ComposerFormatting({ input, value, change, disabled }: Props) {
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState(false);
  const id = useId();

  function apply(marker: string) {
    const el = input.current;
    if (!el || disabled) return;
    let start = el.selectionStart;
    let end = el.selectionEnd;
    let text = value.slice(start, end);
    let selectFrom: number, selectTo: number;
    if (marker.endsWith(" ") || !marker) {
      start = value.slice(0, start).lastIndexOf("\n") + 1;
      const next = value.indexOf("\n", end > start && value[end-1] === "\n" ? end-1 : end);
      end = next < 0 ? value.length : next;
      text = value.slice(start,end).split("\n").map((line,index) =>
        (marker === "1. " ? (index + 1) + ". " : marker) + line.replace(/^(?:#{1,6}|>|[-+*]|\d+\.) +/, "")
      ).join("\n");
      selectFrom = selectTo = start + text.length;
    } else {
      const block = marker === "```";
      const prefix = block ? (start && value[start-1] !== "\n" ? "\n" : "") + marker + "\n" : marker;
      const suffix = block ? "\n" + marker + (end < value.length && value[end] !== "\n" ? "\n" : "") : marker;
      const before = value.slice(0, start);
      const after = value.slice(end);
      const boldOnly = marker === "*" && before.endsWith("**") && !before.endsWith("***")
        && after.startsWith("**") && !after.startsWith("***");
      if (text && !boldOnly && before.endsWith(prefix) && after.startsWith(suffix)) {
        start -= prefix.length;
        end += suffix.length;
        selectFrom = start;
      } else {
        selectFrom = start + prefix.length;
        text = prefix + text + suffix;
      }
      selectTo = selectFrom + el.selectionEnd - el.selectionStart;
    }
    const next = value.slice(0,start) + text + value.slice(end);
    change(next);
    setPreview(false);
    el.focus();
    requestAnimationFrame(() => {
      if (el.value === next) el.setSelectionRange(selectFrom, selectTo);
    });
  }

  return <>
    <button type="button" className="btn btn-icon format-toggle" title="Format message"
      aria-label="Format message" aria-expanded={open} aria-controls={id}
      onClick={() => setOpen(!open)}>Aa</button>
    {open && <div id={id}>
      <div role="group" className="chat-formats" aria-label="Text formatting">
        <select aria-label="Heading style" value="choose" disabled={disabled}
          onChange={event => apply(event.target.value)}>
          <option value="choose" disabled>Style</option>
          <option value="">Paragraph</option>
          <option value="# ">Heading 1</option>
          <option value="## ">Heading 2</option>
          <option value="### ">Heading 3</option>
        </select>
        {formats.map(([name, marker, label]) =>
          <button key={name} type="button" className="btn btn-icon" aria-label={name}
            disabled={disabled} title={name} onClick={() => apply(marker)}>{label}</button>)}
        <button type="button" className="btn" aria-pressed={preview} onClick={() => setPreview(!preview)}>Preview</button>
      </div>
      {preview && <div className="chat-preview" role="region" aria-label="Message preview">
        <ChatMarkdown body={value || "Type a message to preview it."} />
      </div>}
    </div>}
  </>;
}
