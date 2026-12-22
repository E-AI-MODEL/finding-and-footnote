import { useMutation } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { LoaderCircle } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Disclosure } from "@/components/sil/Disclosure";
import { PageHero, Panel } from "@/components/sil/PageHero";
import eaiwork from "@/data/agent-trace-eaiwork.jsonl?raw";
import example from "@/data/agent-trace-example.json?raw";
import { deliverFile } from "@/lib/sil.actions";
import { runAgentTrace } from "@/lib/sil.engine";
import { compactLog, EXAMPLE, PAGES, REASON, STAGE, STATE, stepTime, traceToMarkdown, type AgentTrace, type TraceQuestion, type TraceStep } from "@/lib/sil.trace";

export const Route = createFileRoute("/agent-trace")({
  head: () => ({
    meta: [
      { title: "Agent Trace | SIL Explorer" },
      { name: "description", content: "Follow a policy decision once an agent starts, hands over and acts." },
    ],
  }),
  component: AgentTracePage,
});

const FIRST = 30;
const MAX_FILE = 2_000_000;

const link = "py-1 font-medium underline underline-offset-4 disabled:opacity-60";

function State({ state }: { state: TraceStep["state"] }) {
  return <span className="state" data-state={state}>{STATE[state]}</span>;
}

function Step({ step, questions }: { step: TraceStep; questions: TraceQuestion[] }) {
  const time = step.at ? (step.state === "documented" ? step.at.slice(0, 10) : step.at.slice(11, 19)) : "No time";
  return (
    <li>
      <Disclosure
        label={
          <span className="grid gap-x-5 gap-y-1 sm:grid-cols-[5.5rem_minmax(0,1fr)_8.5rem]">
            <span className="flex items-baseline justify-between gap-3 font-mono text-[13px] text-muted-foreground tabular-nums">{time}<span className="font-sans sm:hidden"><State state={step.state} /></span></span>
            <span>
              <span className="block text-[15px] leading-snug font-medium break-words">{step.headline}</span>
              <span className="mt-0.5 block text-[13px] text-muted-foreground">{STAGE[step.stage]}</span>
              {questions.map((q) => <span key={q.id} className="mt-1.5 block border-l-2 border-[var(--signal)] pl-2.5 text-sm leading-snug break-words">{q.question}</span>)}
            </span>
            <span className="max-sm:hidden"><State state={step.state} /></span>
          </span>
        }
      >
        <div className="space-y-4 pb-4 text-sm leading-relaxed sm:pl-[6.75rem]">
          {questions.map((q) => (
            <div key={q.id}>
              <p className="font-medium break-words">{q.question}</p>
              <p className="mt-1 break-words">{q.why}</p>
              <p className="mt-1 break-words"><span className="font-medium">Next step: </span>{q.next}</p>
            </div>
          ))}
          <p>{step.note}{step.reason && ` ${REASON[step.reason]}`}</p>
          {step.facts.length > 0 && (
            <dl className={step.state === "documented" ? "space-y-2" : "grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1"}>
              {step.facts.map((f) => step.state === "documented" ? <dd key={f.observation} className="break-words">{f.value}</dd> : (
                <div key={f.observation} className="contents"><dt className="text-muted-foreground">{f.label}</dt><dd className="break-words">{f.value}</dd></div>
              ))}
            </dl>
          )}
          {step.raw && <pre className="max-h-72 overflow-auto bg-secondary p-3 font-mono text-[13px] break-all whitespace-pre-wrap">{step.raw}</pre>}
          <p className="text-xs break-all text-muted-foreground">
            {step.source}, {step.place}. {stepTime(step.at)}.{step.sha256 && ` SHA-256 of the file: ${step.sha256}.`}{" "}
            {step.url && <a href={step.url} target="_blank" rel="noopener noreferrer" className="font-medium text-foreground underline underline-offset-4">Open the page</a>}
          </p>
        </div>
      </Disclosure>
    </li>
  );
}

function Result({ trace }: { trace: AgentTrace }) {
  const [all, setAll] = useState(false);
  const asked = new Map(trace.questions.map((q) => [q.id, q]));
  const steps = all ? trace.steps : trace.steps.slice(0, FIRST);
  const v = trace.verdict;
  const name = `sil-explorer-agent-trace${trace.example ? `-example-${trace.example}` : ""}-${trace.created_at.slice(0, 10)}`;
  const save = (body: string, type: string, ending: string) =>
    void deliverFile(new Blob([body], { type: `${type};charset=utf-8` }), `${name}.${ending}`).catch(() => toast.error("The export did not work"));
  return (
    <>
      {v && (
        <Panel id="both-title" title="What can both be true">
          <p className="max-w-2xl text-[17px] leading-relaxed break-words">{v.both}</p>
          <dl className="mt-4">
            {([[v.label, v.access, v.access_state], ["Agent", v.agent, v.agent_state]] as const).map(([label, value, state]) => (
              <div key={label} className="grid gap-x-5 gap-y-0.5 border-t py-3 sm:grid-cols-[8.5rem_minmax(0,1fr)_8.5rem]">
                <dt className="flex justify-between gap-3 text-sm font-semibold">{label}<span className="font-normal sm:hidden"><State state={state} /></span></dt>
                <dd className="text-[15px] leading-snug break-words">{value}</dd>
                <dd className="max-sm:hidden"><State state={state} /></dd>
              </div>
            ))}
          </dl>
          {trace.example && <p className="border-t pt-3 text-sm text-muted-foreground">{EXAMPLE[trace.example]}</p>}
        </Panel>
      )}
      <Panel id="timeline-title" title="Timeline" aside={`${trace.questions.length} open ${trace.questions.length === 1 ? "question" : "questions"}`}>
        {!v && trace.example && <p className="mb-3 text-sm text-muted-foreground">{EXAMPLE[trace.example]}</p>}
        <ol className="record">
          {steps.map((step) => <Step key={step.id} step={step} questions={step.questions.flatMap((id) => asked.get(id) ?? [])} />)}
        </ol>
        {!all && trace.steps.length > FIRST && <button type="button" className="mt-3 min-h-11 rounded-lg border px-4 text-sm font-medium" onClick={() => setAll(true)}>Show all {trace.steps.length} steps</button>}
        {trace.unplaced.length > 0 && (
          <Disclosure label={`Lines without a place (${trace.unplaced.length})`} className="plain mt-2">
            <ul className="space-y-3 py-3 text-sm">
              {trace.unplaced.map((u) => <li key={u.line}><p>Entry {u.line}: {u.reason}</p><pre className="mt-1 overflow-auto rounded-lg border bg-secondary p-2 font-mono text-[13px] break-all whitespace-pre-wrap">{u.raw}</pre></li>)}
            </ul>
          </Disclosure>
        )}
        <ul className="mt-4 list-disc space-y-1 pl-5 text-sm leading-relaxed text-muted-foreground">
          {trace.limits.map((line) => <li key={line}>{line}</li>)}
          <li>An open question is not a finding and does not establish information loss.</li>
        </ul>
        <div className="mt-5 flex flex-wrap gap-2">
          <button type="button" className="min-h-11 rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent" onClick={() => save(traceToMarkdown(trace), "text/markdown", "md")}>Export as Markdown</button>
          <button type="button" className="min-h-11 rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent" onClick={() => save(JSON.stringify(trace, null, 2), "application/json", "json")}>Export as JSON</button>
          {trace.steps.some((s) => s.state === "observed") && <button type="button" className="min-h-11 rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent" onClick={() => save(compactLog(trace), "text/csv", "csv")}>Compact log (CSV)</button>}
        </div>
        <p className="mt-2 text-xs leading-relaxed text-muted-foreground">The compact log names each field once and holds one line per step{trace.unplaced.length > 0 ? `; it leaves out ${trace.unplaced.length} ${trace.unplaced.length === 1 ? "entry" : "entries"} without a place` : ""}. Keep the original as evidence. An export holds values as the log gives them, so read it before you share it. The trace is not saved here: it is gone when you leave this page.</p>
      </Panel>
    </>
  );
}

function AgentTracePage() {
  const [page, setPage] = useState("");
  const [log, setLog] = useState<{ name: string; text: string } | null>(null);
  const run = useMutation({ mutationFn: runAgentTrace, onError: () => toast.error("The trace could not be made") });
  const busy = run.isPending;
  // A choice starts the trace at once; there is no second step to confirm it.
  function trace(nextLog: typeof log, nextPage: string) {
    setLog(nextLog);
    setPage(nextPage);
    if (nextLog || nextPage) run.mutate({ example: null, log: nextLog, page: nextPage || null });
    else run.reset();
  }
  async function choose(file: File) {
    if (file.size > MAX_FILE) { toast.error("This file is larger than 2 MB. Export a shorter period."); return; }
    try { trace({ name: file.name, text: await file.text() }, page); } catch { toast.error("The file could not be read"); }
  }
  return (
    <div>
      <PageHero title="Agent Trace">
        <p>What happens to a policy decision once an agent starts, hands over its work and acts.</p>
      </PageHero>
      <div className="page-panels">
        <Panel id="trace-start-title" title="Sources">
          <div className="sm:grid sm:grid-cols-2 sm:gap-x-8">
            <div>
              <p className="text-sm leading-6 font-medium">Your log <span className="font-normal text-muted-foreground">what was recorded</span></p>
              <div className="mt-1.5 flex min-h-11 flex-wrap items-center gap-x-3">
                <label className="inline-flex min-h-11 cursor-pointer items-center rounded-lg bg-brand px-4 text-sm font-medium text-brand-foreground hover:bg-brand/90 focus-within:ring-3 focus-within:ring-ring">
                  {log ? "Choose another file" : "Choose a file"}
                  <input type="file" accept=".json,.jsonl,.ndjson,.csv,application/json,text/csv" disabled={busy} className="sr-only" onChange={(event) => { const file = event.target.files?.[0]; if (file) void choose(file); event.target.value = ""; }} />
                </label>
                {log && <span className="min-w-0 text-sm break-all">{log.name} <button type="button" disabled={busy} className={link} onClick={() => trace(null, page)}>Remove</button></span>}
              </div>
            </div>
            <div className="max-sm:mt-4">
              <label htmlFor="trace-page" className="block text-sm leading-6 font-medium">Public documentation <span className="font-normal text-muted-foreground">what is promised, optional</span></label>
              <select id="trace-page" value={page} disabled={busy} onChange={(event) => trace(log, event.target.value)} className="mt-1.5 min-h-11 w-full min-w-0 rounded-lg border border-input bg-card px-3 text-sm">
                <option value="">None</option>
                {PAGES.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              </select>
            </div>
          </div>
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            The log stays on this device. Only use one that you are allowed to read. No log at hand? Open an example:{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => run.mutate({ example: "connector", log: { name: "example log", text: example }, page: null })}>blocked connector</button> or{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => run.mutate({ example: "eaiwork", log: { name: "worker-events.jsonl", text: eaiwork }, page: null })}>paused EAIwork mission</button>.
          </p>
          <div aria-live="polite">
            {busy && <p className="mt-3 flex items-start gap-2 text-sm"><LoaderCircle className="mt-0.5 size-4 shrink-0 animate-spin motion-reduce:animate-none" aria-hidden="true" />Making the trace. The first time takes longer: the research engine is loaded in this browser.</p>}
            {run.data && !run.data.ok && <p role="alert" className="mt-3 text-sm leading-relaxed">{run.data.problem}</p>}
          </div>
          <Disclosure label="What a log needs" className="plain mt-2 border-t">
            <div className="space-y-2 pb-3 text-sm leading-relaxed">
              <p>Each entry needs a time and an action. The rest makes the trace sharper: <span className="font-mono text-[13px]">step, agent, target, scope, source, result, actor, task, parent, policy, mission, effect</span>.</p>
              <p>The shortest way to write one is CSV: the field names once at the top, then one line per event. Leave long output out and keep its file name or hash instead.</p>
              <p>For a stop, <span className="font-mono text-[13px]">effect</span> says what it does: refuse new work, reject results or stop running work.</p>
              <p>The log of EAIwork (worker-events.jsonl) is read as it is. Its chain is checked first.</p>
              <p>Set <span className="font-mono text-[13px]">step</span> to policy, start, handoff, check or action. Without it the words of the action decide, and the trace shows which word that was. Common names from audit exports, such as CreationTime, Operation and UserId, are recognised.</p>
              <p>An entry that cannot be placed is listed with the reason. It is not left out.</p>
            </div>
          </Disclosure>
        </Panel>
        {run.data?.ok && !busy && <Result key={run.data.trace.sha256} trace={run.data.trace} />}
      </div>
    </div>
  );
}
