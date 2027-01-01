import { Link } from "@tanstack/react-router";
import { ArrowRight, FileCheck2, Scissors, Send } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { deliverFile } from "@/lib/sil.actions";
import { stepCard, traceCard } from "@/lib/sil.cards";
import { compactLog, EXAMPLE, fromLog, insideRepo, ofRead, projectFacts, REASON, STAGE, STATE, stepTime, traceOutcome, traceToMarkdown, type AgentTrace, type TraceQuestion, type TraceStep } from "@/lib/sil.trace";
import { topTraceItems, traceItems } from "@/lib/sil.trace.items";
import { previousTrace, type From } from "@/lib/sil.trace.store";
import { projectTrail } from "@/lib/sil.trail";
import { ActionBar, step as nextStep, type Layer } from "./ActionBar";
import { ActionMenu, type Act } from "./ActionMenu";
import { Disclosure } from "./Disclosure";
import { ItemRow } from "./ItemRow";
import { Panel } from "./PageHero";
import { RecordTrail } from "./RecordTrail";
import { shareActs, TakeCard } from "./TakeCard";
import { TraceProjects } from "./TraceProjects";

const FIRST = 30;

const link = "py-1 font-medium underline underline-offset-4 disabled:opacity-60";

function State({ state }: { state: TraceStep["state"] }) {
  return <span className="state" data-state={state}>{STATE[state]}</span>;
}

/** What one step stands on: its open question, what the source gives and where that is. */
function StepDetail({ step, questions, trace }: { step: TraceStep; questions: TraceQuestion[]; trace: AgentTrace }) {
  return (
    <div className="space-y-4 text-sm leading-relaxed">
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
          {step.facts.map((f) => step.state === "documented" ? <dd key={f.observation} className="break-words">{f.field !== "sentence" && <span className="font-medium">{f.label}: </span>}{f.value}</dd> : (
            <div key={f.observation} className="contents"><dt className="text-muted-foreground">{f.label}</dt><dd className="break-words">{f.value}</dd></div>
          ))}
        </dl>
      )}
      {step.raw && <pre className="max-h-72 overflow-auto bg-secondary p-3 font-mono text-[13px] break-all whitespace-pre-wrap">{step.raw}</pre>}
      <p className="text-xs break-all text-muted-foreground">
        {step.source}, {step.place}. {stepTime(step.at)}.{step.sha256 && ` SHA-256 of the file: ${step.sha256}.`}{" "}
        {step.url && <a href={step.url} target="_blank" rel="noopener noreferrer" className="font-medium text-foreground underline underline-offset-4">Open the source</a>}
      </p>
      <TakeCard card={() => stepCard(step, questions, trace)} name={step.headline} className="justify-end" />
    </div>
  );
}

/** One step in the whole list, closed until somebody wants it. */
function Step({ step, questions, trace }: { step: TraceStep; questions: TraceQuestion[]; trace: AgentTrace }) {
  const time = step.at ? (step.url ? step.at.slice(0, 10) : step.at.slice(11, 19)) : "No time";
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
        <div className="pb-4 sm:pl-[6.75rem]"><StepDetail step={step} questions={questions} trace={trace} /></div>
      </Disclosure>
    </li>
  );
}

/** The whole trace: every project, table and step. */
function Whole({ trace, open, follow }: { trace: AgentTrace; open: (source: string) => void; follow: (repo: string) => void }) {
  const [all, setAll] = useState(false);
  const asked = new Map(trace.questions.map((q) => [q.id, q]));
  // With many pages the ones whose last change touched no rule stand apart, so the changes are not buried.
  const quiet = trace.sources.length > 0 ? trace.steps.filter((s) => s.state === "not_established" && s.place === "Recent work") : trace.coverage.length > 1 ? trace.steps.filter((s) => s.id.startsWith("change-") && s.facts.length === 0 && s.questions.length === 0) : [];
  const inside = trace.steps.filter(insideRepo);
  const told = trace.steps.filter((s) => !quiet.includes(s) && !insideRepo(s));
  const steps = all ? told : told.slice(0, FIRST);
  const row = (step: TraceStep) => <Step key={step.id} step={step} trace={trace} questions={step.questions.flatMap((id) => asked.get(id) ?? [])} />;
  const v = trace.verdict;
  const ofRepo = trace.coverage[0]?.id === "repo";
  const outcome = traceOutcome(trace);
  return (
    <>
      <Panel id="outcome-title" title="What came out" aside={trace.inputs.length === 1 ? trace.inputs[0]?.name : `${trace.inputs.length} sources`}>
        <dl>
          {outcome.rows.map((line) => (
            <div key={line.label} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3 border-t py-2.5 text-[15px] leading-snug">
              <dt className="font-semibold">{line.label}</dt>
              <dd className={`break-words ${line.found ? "" : "text-muted-foreground"}`}>{line.text}</dd>
            </div>
          ))}
        </dl>
      </Panel>
      {trace.projects.length > 0 && <TraceProjects projects={trace.projects} follow={follow} />}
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
      {trace.coverage.length > 0 && (
        <Panel id="coverage-title" title={ofRepo ? "What the rules cover" : "What the documentation covers"}>
          <p className="mb-3 max-w-2xl text-sm leading-relaxed text-muted-foreground">Sentences recognised per step. Zero means not recognised, not absent.</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-muted-foreground"><th className="py-2 pr-3 font-normal">{ofRepo ? "Repository" : "Publisher"}</th>{(["Rule", "Start", "Control", "Action"] as const).map((h) => <th key={h} className="whitespace-nowrap px-1.5 py-2 text-right font-normal">{h}</th>)}<th className="whitespace-nowrap py-2 pl-3 text-right font-normal max-sm:hidden">Last change</th></tr></thead>
              <tbody>
                {trace.coverage.map((c) => (
                  <tr key={c.id} className="border-t">
                    <td className="py-1 pr-3">{trace.coverage.length > 1 ? <button type="button" className={`${link} min-h-9 text-left`} onClick={() => open(c.id)}>{c.name}</button> : <span className="inline-block py-2">{c.name}</span>}</td>
                    {([c.policy, c.start, c.control, c.action]).map((n, i) => <td key={["policy", "start", "control", "action"][i]} className={`px-1.5 text-right font-mono tabular-nums ${n === 0 ? "font-medium text-[var(--signal)]" : ""}`}>{n}</td>)}
                    <td className="pl-3 text-right font-mono text-[13px] tabular-nums max-sm:hidden">{c.changed_at.slice(0, 10)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      {trace.sources.length > 0 && (
        <Panel id="linked-title" title="Agents in our own sources">
          <p className="mb-3 max-w-2xl text-sm leading-relaxed text-muted-foreground">Recent work that carries the trace of an agent. Open a repository to follow it to review, checks and merge.</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-muted-foreground"><th className="py-2 pr-3 font-normal">Repository</th>{(["Pull requests", "Likely", "Commits"] as const).map((h) => <th key={h} className="px-1.5 py-2 text-right font-normal break-normal">{h}</th>)}</tr></thead>
              <tbody>
                {trace.sources.map((s) => (
                  <tr key={s.repo} className="border-t">
                    <td className="py-1 pr-3"><button type="button" aria-label={s.repo} className={`${link} min-h-9 text-left`} onClick={() => open(`repo:${s.repo}`)}><span className="max-sm:block max-sm:text-xs max-sm:font-normal">{s.repo.split("/")[0]}/</span>{s.repo.split("/")[1]}</button></td>
                    {[ofRead(s.named, s.pulls), s.pulls === null ? "not read" : String(s.likely), ofRead(s.commits_named, s.commits)].map((n, i) => <td key={["pulls", "likely", "commits"][i]} className="px-1.5 text-right font-mono text-[13px] whitespace-nowrap tabular-nums">{n}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      {inside.length > 0 && (
        <Panel id="inside-title" title="What agents do in this repository">
          <p className="mb-3 max-w-2xl text-sm leading-relaxed text-muted-foreground">Agents that run here, code that works with a model, work that agents changed, and text that could steer them. Read from the files, never run.</p>
          <ol className="record">{inside.map(row)}</ol>
        </Panel>
      )}
      <Panel id="timeline-title" title="Timeline" aside={`${trace.questions.length} open ${trace.questions.length === 1 ? "question" : "questions"}`}>
        {!v && trace.example && <p className="mb-3 text-sm text-muted-foreground">{EXAMPLE[trace.example]}</p>}
        <ol className="record">
          {steps.map(row)}
        </ol>
        {!all && told.length > FIRST && <button type="button" className="mt-3 min-h-11 rounded-lg border px-4 text-sm font-medium" onClick={() => setAll(true)}>Show all {told.length} steps</button>}
        {quiet.length > 0 && <Disclosure label={`${trace.sources.length > 0 ? "Sources without a trace of an agent" : "Pages whose last change touched no recognised rule"} (${quiet.length})`} className="mt-2"><ol className="record">{quiet.map(row)}</ol></Disclosure>}
        {trace.unplaced.length > 0 && (
          <Disclosure label={`Lines without a place (${trace.unplaced.length})`} className="mt-2">
            <ul className="space-y-3 py-3 text-sm">
              {trace.unplaced.map((u) => <li key={u.line}><p>Entry {u.line}: {u.reason}</p><pre className="mt-1 overflow-auto rounded-lg border bg-secondary p-2 font-mono text-[13px] break-all whitespace-pre-wrap">{u.raw}</pre></li>)}
            </ul>
          </Disclosure>
        )}
        <Disclosure label="Limits of this trace" className="mt-4 text-sm">
        <ul className="list-disc space-y-1 pl-5 leading-relaxed text-muted-foreground">
          {trace.limits.map((line) => <li key={line}>{line}</li>)}
          <li>An open question is not a finding and does not establish information loss.</li>
        </ul>
        </Disclosure>
      </Panel>
    </>
  );
}


const exportActs = (trace: AgentTrace): Act[] => {
  const name = `sil-explorer-agent-trace${trace.example ? `-example-${trace.example}` : ""}-${trace.created_at.slice(0, 10)}`;
  const save = (body: string, type: string, ending: string) => void deliverFile(new Blob([body], { type: `${type};charset=utf-8` }), `${name}.${ending}`).catch(() => toast.error("The export did not work"));
  const unplaced = trace.unplaced.length;
  return [
    { icon: Send, title: "Send it to a colleague", hint: "A readable report (.md) for a mail, a ticket, GitHub or Notion.", run: () => save(traceToMarkdown(trace), "text/markdown", "md") },
    { icon: FileCheck2, title: "Keep the evidence", hint: "All steps with their sources (.json), to check or prove something later.", run: () => save(JSON.stringify(trace, null, 2), "application/json", "json") },
    ...(trace.steps.some(fromLog) ? [{ icon: Scissors, title: "Make the log shorter", hint: `One line per step (.csv)${unplaced > 0 ? `, without ${unplaced} ${unplaced === 1 ? "entry" : "entries"} that had no place` : ""}. Keep the original as evidence.`, run: () => save(compactLog(trace), "text/csv", "csv") }] : []),
    ...shareActs(() => traceCard(trace), traceCard(trace).check),
  ];
};

type Props = { trace: AgentTrace; before: AgentTrace | null; from: From | null; layer: Layer; again: () => void; open: (source: string) => void; follow: (repo: string) => void };

/** A trace in the same layers as every result: the overview, one step or project, and the whole trace. */
export function AgentLayers({ trace, before, from, layer, again, open, follow }: Props) {
  const items = traceItems(trace), top = topTraceItems(items);
  const chosen = items.find((i) => i.key === layer.item);
  if (chosen) {
    const at = items.indexOf(chosen), next = items[at + 1];
    const { body } = chosen;
    const go = body.type === "project" && !body.project.followed ? body.project.repo : null;
    return (
      <div className="page-panels pt-4">
        <article className="panel panel-working">
          <p className="sil-section-tag border-b pb-2.5">{chosen.kind}</p>
          <h1 className="my-3 text-lg leading-snug font-semibold break-words">{chosen.title}</h1>
          {body.type === "step" ? <StepDetail step={body.step} questions={body.questions} trace={trace} /> : (
            <div className="space-y-2 text-[15px] leading-relaxed">
              <p className="break-words">{body.project.title}</p>
              <p className="text-sm text-muted-foreground">{projectFacts(body.project).join(" · ")}</p>
              <p className="text-sm"><a href={body.project.url} target="_blank" rel="noopener noreferrer" className={link}>Open it on GitHub<span className="sr-only"> (opens in a new window)</span></a></p>
              <p className="border-t pt-3 text-sm text-muted-foreground">{body.project.followed ? "This project is followed in this trace." : "Following it reads how this project took the vulnerability up, and where an agent took part. This trace stays one step back."}</p>
            </div>
          )}
        </article>
        <ActionBar back={{ view: layer.view }} label={layer.view === "all" ? "All" : "Overview"}>
          {go ? <button type="button" onClick={() => follow(go)} className={nextStep}>Follow this project <ArrowRight className="size-4" aria-hidden="true" /></button>
            : next && <Link to="." search={{ item: next.key, view: layer.view }} className={nextStep}>Next: {next.kind.toLowerCase()} <ArrowRight className="size-4" aria-hidden="true" /></Link>}
        </ActionBar>
      </div>
    );
  }
  if (layer.view === "all" || layer.view === "evidence") return <div className="page-panels pt-4"><h1 className="page-title">The whole trace</h1><Whole trace={trace} open={open} follow={follow} /><ActionBar back={{}} label="Overview" /></div>;
  const outcome = traceOutcome(trace), trail = projectTrail(trace);
  const name = trace.inputs.length === 1 ? trace.inputs[0]?.name ?? "" : `${trace.inputs.length} sources`;
  const had = new Set(before?.steps.map((s) => s.id));
  const added = before && before.inputs[0]?.name === trace.inputs[0]?.name ? trace.steps.filter((s) => !had.has(s.id)).length : null;
  return (
    <div className="page-panels pt-4">
      {(before || from) && (
        <div className="border-l-2 border-(--dossier-red) pl-3 text-sm">
          {added !== null && <p className="leading-relaxed">{added > 0 ? `This step added ${added} ${added === 1 ? "event" : "events"} to the trace.` : "This step brought nothing new."}</p>}
          <p className="flex flex-wrap gap-x-5">
            {before && <button type="button" onClick={previousTrace} className={`${link} min-h-11 cursor-pointer`}>Previous trace</button>}
            {from && <Link to="/result/$id" params={{ id: from.run }} search={{ item: from.item }} className={`${link} inline-flex min-h-11 items-center`}>Back to where this began</Link>}
          </p>
        </div>
      )}
      <section aria-label="Overview" className="panel panel-working">
        <div className="-mt-2 flex items-center justify-between gap-3 border-b">
          <p className="sil-section-tag min-w-0 truncate">{name}</p>
          <div className="flex shrink-0 items-center gap-5"><button type="button" onClick={again} className="min-h-11 cursor-pointer text-sm font-medium">New</button><ActionMenu label="Share" name="this trace" acts={exportActs(trace)} /></div>
        </div>
        <h1 className="mt-4 text-xl leading-tight font-semibold text-pretty break-words sm:text-2xl">{traceCard(trace).title}</h1>
        {trail && <div className="mt-3"><RecordTrail trail={trail} /></div>}
        {!trail && <dl className="mt-3">{outcome.rows.map((r) => <div key={r.label} className="grid grid-cols-[6rem_minmax(0,1fr)] gap-3 border-t py-1.5 text-sm leading-snug"><dt className="font-semibold">{r.label}</dt><dd className={r.found ? "" : "text-muted-foreground"}>{r.text}</dd></div>)}</dl>}
        {trace.example && <p className="mt-3 text-sm text-muted-foreground">{EXAMPLE[trace.example]}</p>}
        <p className="mt-3 text-xs text-muted-foreground">Not saved: it stays while this tab is open.</p>
      </section>
      <section aria-label="Where to start" className="panel">
        {top.length > 0 && <div className="panel-head"><h2 className="text-base font-semibold">Where to start</h2></div>}
        <ul className="sil-item-list">{top.map((i) => <ItemRow key={i.key} tag={i.kind} aside={i.body.type === "project" && i.body.project.suggested ? "Suggested" : null} title={i.title} text={i.text} to={{ item: i.key }} />)}</ul>
        <p className={top.length > 0 ? "border-t" : ""}><Link to="." search={{ view: "all" }} className="flex min-h-12 items-center justify-between text-sm font-medium">See the whole trace<ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></Link></p>
      </section>
    </div>
  );
}
