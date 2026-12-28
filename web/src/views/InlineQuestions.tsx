import { useEffect, useId, useRef, useState } from "react";
import { AnvilApiClient, ApiError } from "../api";
import type { ProjectState } from "./ChannelProject";

type Question = {
  question: string;
  multiple: boolean;
  choices: string[];
  recommended?: number;
  reason?: string;
};
type Answer = { selected: string[]; custom: string };

export function InlineQuestions({ api, channel, source, project, onSubmitted }: {
  api: AnvilApiClient;
  channel: string;
  source: number;
  project?: ProjectState["projects"][number];
  onSubmitted: (post?: unknown) => void;
}) {
  const [open, setOpen] = useState(false);
  const [questions, setQuestions] = useState<Question[]>([]);
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [complete, setComplete] = useState(false);
  const group = useId();
  const heading = useRef<HTMLDivElement>(null);
  const current = questions[step];
  const answer = answers[step];
  const values = answers.map(a => [...a.selected, a.custom.trim()].filter(Boolean).join(", "));
  const target = { source, digest: project?.digest, revision: project?.revision };
  useEffect(() => {
    if (open && questions.length) heading.current?.focus();
  }, [step, questions, open]);

  async function load() {
    setBusy(true);
    setError("");
    try {
      const result = await api.channelProject<Question[]>(channel, { action: "question-options", ...target });
      if (!Array.isArray(result) || !result.length) throw new Error();
      setQuestions(result);
      setAnswers(result.map(() => ({ selected: [], custom: "" })));
    } catch (err) {
      setError(err instanceof ApiError ? err.userMessage : "Couldn’t load questions. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    if (busy || current || !questions.length) return;
    setBusy(true);
    setError("");
    try {
      const result = await api.channelProject(channel, {
        action: project ? "answer" : "reply-questions", ...target, answers: values,
      });
      setComplete(true);
      onSubmitted(project ? undefined : result);
    } catch (err) {
      setError(err instanceof ApiError ? err.userMessage : "Couldn’t submit answers. Check the channel and try again.");
    } finally {
      setBusy(false);
    }
  }

  function update(value: Answer) {
    setAnswers(previous => previous.map((entry, index) => index === step ? value : entry));
  }

  if (complete) return <span role="status" className="plan-meta">{project ? "Draft updated" : "Answers sent"}</span>;
  const count = project?.questions?.length;
  const label = count ? "Answer " + count + (count === 1 ? " question" : " questions") : "Answer questions";
  return <div className="inline-questions">
    <button type="button" className="btn btn-sm" aria-expanded={open} onClick={() => {
      setOpen(!open);
      if (!open && !questions.length && !busy) void load();
    }}>{open ? "Hide questions" : answers.length ? "Resume answers" : label}</button>
    {open && <div className="question-sheet">
      <div ref={heading} tabIndex={-1} className="question-step">
        {current ? "Question " + (step + 1) + " of " + questions.length : questions.length ? "Review answers" : "Questions"}
        {" · "}{project ? "Draft v" + project.revision : "Channel reply"}
      </div>
      {busy && <span role="status">{questions.length ? "Submitting…" : "Getting choices from the coordinator…"}</span>}
      {error && <div role="alert">{error}</div>}
      {!questions.length && !busy && <button type="button" className="btn btn-sm" onClick={load}>Retry</button>}
      {current && <fieldset key={step}>
        <legend>{current.question}</legend>
        <span className="plan-meta">{!current.choices.length ? "Suggestions unavailable. Write your answer below." :
          current.multiple ? "Select all that apply" : "Choose one"}</span>
        {current.choices.map((choice, index) =>
          <label className="question-option" key={choice}>
            <input type={current.multiple ? "checkbox" : "radio"} name={group} checked={answer.selected.includes(choice)}
              onChange={event => update(current.multiple ? { ...answer, selected: event.target.checked ?
                [...answer.selected, choice] : answer.selected.filter(value => value !== choice) } : { selected: [choice], custom: "" })} />
            <span>{choice}{current.recommended === index + 1 && <>
              {" "}<strong>Recommended</strong><span className="plan-meta">{current.reason}</span>
            </>}</span>
          </label>
        )}
        <label>{current.multiple ? "Other choices" : current.choices.length ? "Or write your own" : "Your answer"}
          <input type="text" className="input" maxLength={320} value={answer.custom}
            onChange={event => update({ selected: current.multiple ? answer.selected : [], custom: event.target.value })} />
        </label>
        {values[step].length > 320 && <span role="alert">Shorten this answer to 320 characters.</span>}
      </fieldset>}
      {!current && questions.length > 0 && <>
        <dl>{questions.map((entry, index) => <div key={index}><dt>{entry.question}</dt><dd>{values[index]}</dd></div>)}</dl>
        <span className="plan-meta">{project ? "Save as a new draft for review. Approval and Start are separate." :
          "Send one message to the coordinator, visible to everyone in this channel."}</span>
      </>}
      {!!questions.length && <div className="project-actions">
        {step > 0 && <button type="button" className="btn btn-sm" disabled={busy} onClick={() => {
          setError("");
          setStep(step - 1);
        }}>Back</button>}
        {current ? <button type="button" className="btn btn-sm btn-primary" disabled={!values[step] || values[step].length > 320}
          onClick={() => setStep(step + 1)}>{step + 1 === questions.length ? "Review answers" : "Next"}</button> :
          <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={submit}>
            {project ? "Save answers" : "Send answers"}
          </button>}
      </div>}
    </div>}
  </div>;
}
