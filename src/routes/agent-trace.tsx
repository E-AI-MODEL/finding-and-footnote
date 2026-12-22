import { useMutation } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { LoaderCircle } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Disclosure } from "@/components/sil/Disclosure";
import { AgentNav } from "@/components/sil/MainNav";
import { PageHero, Panel } from "@/components/sil/PageHero";
import eaiwork from "@/data/agent-trace-eaiwork.jsonl?raw";
import example from "@/data/agent-trace-example.json?raw";
import { deliverFile } from "@/lib/sil.actions";
import { runAgentTrace } from "@/lib/sil.engine";
import { compactLog, EXAMPLE, MISSING, PAGES, REASON, STAGE, STATE, stepTime, traceToMarkdown, type AgentTrace, type TraceQuestion, type TraceStep } from "@/lib/sil.trace";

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
const badge: Record<TraceStep["state"], string> = {
  documented: "border-input bg-card text-foreground",
  observed: "border-brand bg-brand text-brand-foreground",
  not_established: "border-dashed border-foreground/50 bg-transparent text-foreground",
};

function State({ state }: { state: TraceStep["state"] }) {
  return <span className={`inline-flex min-h-6 shrink-0 items-center rounded-md border px-2 text-xs font-medium ${badge[state]}`}>{STATE[state]}</span>;
}

function Question({ q }: { q: TraceQuestion }) {
  return (
    <div className="tile">
      <p className="text-xs font-medium text-muted-foreground">{MISSING[q.missing]}</p>
      <p className="mt-1 text-sm leading-relaxed font-medium break-words">{q.question}</p>
      <p className="mt-1 text-sm leading-relaxed break-words text-muted-foreground">{q.why}</p>
      <p className="mt-2 text-sm leading-relaxed break-words"><span className="font-medium">Next step: </span>{q.next}</p>
    </div>
  );
}

function Step({ step, questions }: { step: TraceStep; questions: TraceQuestion[] }) {
  return (
    <li className={`rounded-lg border ${step.state === "not_established" ? "border-dashed border-foreground/40" : "border-input/70"}`}>
      <Disclosure
        className="p-1"
        label={
          <span className="block">
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="text-xs font-semibold">{STAGE[step.stage]}</span>
              <State state={step.state} />
              {step.at && <span className="font-mono text-xs text-muted-foreground tabular-nums">{step.state === "documented" ? step.at.slice(0, 10) : step.at.slice(11, 16)}</span>}
            </span>
            <span className="mt-1.5 block text-[15px] leading-snug font-medium break-words">{step.headline}</span>
            {questions.length > 0 && <span className="mt-1 block text-sm font-normal text-muted-foreground">{questions.map((q) => MISSING[q.missing]).filter((x, i, all) => all.indexOf(x) === i).join(", ")}</span>}
          </span>
        }
      >
        <div className="space-y-3 p-3">
          {questions.map((q) => <Question key={q.id} q={q} />)}
          <p className="text-sm leading-relaxed">{step.note}{step.reason && ` ${REASON[step.reason]}`}</p>
          {step.facts.length > 0 && (
            <dl className="space-y-2 text-sm">
              {step.facts.map((f) => (
                <div key={f.observation}>
                  <dt className="text-xs text-muted-foreground">{f.label}</dt>
                  <dd className="leading-relaxed break-words">{f.value}</dd>
                </div>
              ))}
            </dl>
          )}
          {step.raw && <pre className="max-h-72 overflow-auto rounded-lg border bg-secondary p-3 font-mono text-[13px] break-all whitespace-pre-wrap">{step.raw}</pre>}
          <p className="text-xs leading-relaxed break-all text-muted-foreground">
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
          {trace.example && <p className="mb-3 text-sm text-muted-foreground">{EXAMPLE[trace.example]}</p>}
          <div className="grid gap-3 sm:grid-cols-2">
            {([[v.label, v.access, v.access_state], ["Agent", v.agent, v.agent_state]] as const).map(([label, value, state]) => (
              <div key={label} className="tile">
                <div className="flex items-center justify-between gap-2"><p className="text-sm font-semibold">{label}</p><State state={state} /></div>
                <p className="mt-2 text-[15px] leading-relaxed break-words">{value}</p>
              </div>
            ))}
          </div>
          <p className="mt-3 text-[15px] leading-relaxed break-words">{v.both}</p>
        </Panel>
      )}
      <Panel id="timeline-title" title="Timeline" aside={`${trace.questions.length} open ${trace.questions.length === 1 ? "question" : "questions"}`}>
        {!v && trace.example && <p className="mb-3 text-sm text-muted-foreground">{EXAMPLE[trace.example]}</p>}
        <ol className="space-y-2.5">
          {steps.map((step) => <Step key={step.id} step={step} questions={step.questions.flatMap((id) => asked.get(id) ?? [])} />)}
        </ol>
        {!all && trace.steps.length > FIRST && <button type="button" className="mt-3 min-h-11 rounded-lg border px-4 text-sm font-medium" onClick={() => setAll(true)}>Show all {trace.steps.length} steps</button>}
        {trace.unplaced.length > 0 && (
          <Disclosure label={`Lines without a place (${trace.unplaced.length})`} className="mt-3 rounded-lg border border-input/70 p-1">
            <ul className="space-y-3 p-3 text-sm">
              {trace.unplaced.map((u) => <li key={u.line}><p>Entry {u.line}: {u.reason}</p><pre className="mt-1 overflow-auto rounded-lg border bg-secondary p-2 font-mono text-[13px] break-all whitespace-pre-wrap">{u.raw}</pre></li>)}
            </ul>
          </Disclosure>
        )}
        <ul className="mt-4 list-disc space-y-1 pl-5 text-sm leading-relaxed text-muted-foreground">
          {trace.limits.map((line) => <li key={line}>{line}</li>)}
          <li>An open question is not a finding and does not establish information loss.</li>
        </ul>
        <div className="mt-5 flex flex-wrap gap-2">
          <button type="button" className="min-h-11 rounded-lg bg-brand px-4 text-sm font-medium text-brand-foreground hover:bg-brand/90" onClick={() => save(traceToMarkdown(trace), "text/markdown", "md")}>Export as Markdown</button>
          <button type="button" className="min-h-11 rounded-lg border bg-card px-4 text-sm font-medium hover:bg-accent" onClick={() => save(JSON.stringify(trace, null, 2), "application/json", "json")}>Export as JSON</button>
          {trace.steps.some((s) => s.state === "observed") && <button type="button" className="min-h-11 rounded-lg border bg-card px-4 text-sm font-medium hover:bg-accent" onClick={() => save(compactLog(trace), "text/csv", "csv")}>Compact log (CSV)</button>}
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
  async function choose(file: File) {
    if (file.size > MAX_FILE) { toast.error("This file is larger than 2 MB. Export a shorter period."); return; }
    try { setLog({ name: file.name, text: await file.text() }); } catch { toast.error("The file could not be read"); }
  }
  return (
    <div>
      <PageHero title="Agent Trace">
        <p>Follow a policy decision once an agent starts, hands over its work and acts. See what is documented, what was observed and what is not established.</p>
      </PageHero>
      <div className="page-panels">
        <Panel id="trace-start-title" title="Start a trace">
          <AgentNav />
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="tile">
              <label htmlFor="trace-page" className="text-sm font-semibold">Public documentation</label>
              <p className="mt-1 text-sm leading-relaxed text-muted-foreground">What policy and product promise.</p>
              <select id="trace-page" value={page} disabled={busy} onChange={(event) => setPage(event.target.value)} className="mt-3 min-h-11 w-full min-w-0 rounded-lg border border-input bg-card px-3 text-sm">
                <option value="">No page</option>
                {PAGES.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              </select>
            </div>
            <div className="tile">
              <p className="text-sm font-semibold">Log from your own environment</p>
              <p className="mt-1 text-sm leading-relaxed text-muted-foreground">What was recorded. JSON, JSON Lines or CSV, 2 MB at most. It stays on this device.</p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <label className="inline-flex min-h-11 cursor-pointer items-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent focus-within:ring-3 focus-within:ring-ring">
                  Choose a log
                  <input type="file" accept=".json,.jsonl,.ndjson,.csv,application/json,text/csv" disabled={busy} className="sr-only" onChange={(event) => { const file = event.target.files?.[0]; if (file) void choose(file); event.target.value = ""; }} />
                </label>
                {log && <span className="min-w-0 text-sm break-all">{log.name} <button type="button" className="min-h-9 underline underline-offset-4" onClick={() => setLog(null)}>Remove</button></span>}
              </div>
              <p className="mt-2 text-xs leading-relaxed text-muted-foreground">Only use a log that you are allowed to read.</p>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            <button type="button" disabled={busy || (!page && !log)} onClick={() => run.mutate({ example: null, log, page: page || null })} className="inline-flex min-h-12 basis-full items-center justify-center gap-2 rounded-xl bg-brand px-5 text-sm font-semibold text-brand-foreground hover:bg-brand/90 disabled:opacity-65 sm:basis-auto">
              {busy && <LoaderCircle className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
              {busy ? "Making the trace" : "Make the trace"}
            </button>
            <button type="button" disabled={busy} onClick={() => run.mutate({ example: "connector", log: { name: "example log", text: example }, page: null })} className="min-h-12 flex-1 whitespace-nowrap rounded-xl border bg-card px-4 text-sm font-medium hover:bg-accent disabled:opacity-65 sm:flex-none">Connector example</button>
            <button type="button" disabled={busy} onClick={() => run.mutate({ example: "eaiwork", log: { name: "worker-events.jsonl", text: eaiwork }, page: null })} className="min-h-12 flex-1 whitespace-nowrap rounded-xl border bg-card px-4 text-sm font-medium hover:bg-accent disabled:opacity-65 sm:flex-none">EAIwork example</button>
          </div>
          <div aria-live="polite">
            {busy && <p className="mt-3 text-sm text-muted-foreground">The first time takes longer: the research engine is loaded in this browser.</p>}
            {run.data && !run.data.ok && <p role="alert" className="mt-3 text-sm leading-relaxed">{run.data.problem}</p>}
          </div>
          <Disclosure label="What a log needs" className="mt-4 rounded-lg border border-input/70 p-1">
            <div className="space-y-2 p-3 text-sm leading-relaxed">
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
