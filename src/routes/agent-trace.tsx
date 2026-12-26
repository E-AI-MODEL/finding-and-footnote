import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";
import { z } from "zod";

import { Disclosure } from "@/components/sil/Disclosure";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { TraceProjects } from "@/components/sil/TraceProjects";
import { TakeCard } from "@/components/sil/TakeCard";
import { WhatNow } from "@/components/sil/WhatNow";
import { RecordTrail } from "@/components/sil/RecordTrail";
import { WorkspaceFigure } from "@/components/sil/WorkspaceFigure";
import { projectTrail } from "@/lib/sil.trail";
import { Working } from "@/components/sil/Working";
import eaiwork from "@/data/agent-trace-eaiwork.jsonl?raw";
import example from "@/data/agent-trace-example.json?raw";
import { stepCard, traceCard } from "@/lib/sil.cards";
import { deliverFile } from "@/lib/sil.actions";
import { compactLog, cveId, EXAMPLE, fromLog, insideRepo, ofRead, PAGES, PUBLISHERS, REASON, repoName, STAGE, STATE, stepTime, traceOutcome, traceToMarkdown, type AgentTrace, type TraceQuestion, type TraceStep } from "@/lib/sil.trace";
import { clearTrace, startTrace, useTrace } from "@/lib/sil.trace.store";

const SOURCES: ReadonlySet<string> = new Set(["all", ...PUBLISHERS.map(([id]) => id), ...PAGES.map(([id]) => id)]);

export const Route = createFileRoute("/agent-trace")({
  // A link from Discovery names the page to follow. Anything that is not on the fixed list is ignored.
  validateSearch: z.object({ source: z.string().max(60).optional().catch(undefined), cve: z.string().max(20).optional().catch(undefined) }),
  head: () => ({
    meta: [
      { title: "Agent Trace | SIL Explorer" },
      { name: "description", content: "Follow a rule for an AI agent from policy to action, with a source for every step." },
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
      </Disclosure>
    </li>
  );
}

function Result({ trace, open, follow }: { trace: AgentTrace; open: (source: string) => void; follow: (repo: string) => void }) {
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
  const name = `sil-explorer-agent-trace${trace.example ? `-example-${trace.example}` : ""}-${trace.created_at.slice(0, 10)}`;
  const save = (body: string, type: string, ending: string) =>
    void deliverFile(new Blob([body], { type: `${type};charset=utf-8` }), `${name}.${ending}`).catch(() => toast.error("The export did not work"));
  const outcome = traceOutcome(trace);
  const [first] = trace.questions;
  const trail = projectTrail(trace);
  return (
    <>
      <Panel id="outcome-title" title="What came out" aside={trace.inputs.length === 1 ? trace.inputs[0]?.name : `${trace.inputs.length} sources`}>
        {outcome.headline && <p className="mb-3 text-lg leading-snug font-semibold break-words">{outcome.headline}</p>}
        {trail && <div className="mb-4"><RecordTrail trail={trail} /></div>}
        <dl>
          {outcome.rows.map((line) => (
            <div key={line.label} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3 border-t py-2.5 text-[15px] leading-snug">
              <dt className="font-semibold">{line.label}</dt>
              <dd className={`break-words ${line.found ? "" : "text-muted-foreground"}`}>{line.text}</dd>
            </div>
          ))}
        </dl>
        {first && <p className="border-t pt-3 text-[15px] leading-relaxed break-words"><span className="font-semibold">Start here: </span>{first.question} <span className="text-muted-foreground">{first.next}</span></p>}
        <TakeCard card={() => traceCard(trace)} name="what came out" className="mt-2 justify-end border-t pt-1" />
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
        {quiet.length > 0 && <Disclosure label={`${trace.sources.length > 0 ? "Sources without a trace of an agent" : "Pages whose last change touched no recognised rule"} (${quiet.length})`} className="plain mt-2"><ol className="record">{quiet.map(row)}</ol></Disclosure>}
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
      </Panel>
      <WhatNow
        choices={[
          { title: "Send it to a colleague", hint: "A readable report (.md) for a mail, a ticket, GitHub or Notion.", run: () => save(traceToMarkdown(trace), "text/markdown", "md") },
          { title: "Keep the evidence", hint: "All steps with their sources (.json), to check or prove something later.", run: () => save(JSON.stringify(trace, null, 2), "application/json", "json") },
          ...(trace.steps.some(fromLog) ? [{ title: "Make the log shorter", hint: `One line per step (.csv)${trace.unplaced.length > 0 ? `, without ${trace.unplaced.length} ${trace.unplaced.length === 1 ? "entry" : "entries"} that had no place` : ""}. Keep the original as evidence.`, run: () => save(compactLog(trace), "text/csv", "csv") }] : []),
        ]}
        note="An export holds values as the log gives them, so read it before you share it. This trace is not saved: it stays while this tab is open."
      />
    </>
  );
}

function AgentTracePage() {
  const { source, cve: wanted } = Route.useSearch();
  const navigate = Route.useNavigate();
  const { request, note, trace: made, problem } = useTrace();
  const busy = note !== null;
  const log = request && !request.example ? request.log : null;
  const page = request?.page ?? "";
  const repo = page.startsWith("repo:") ? page.slice(5) : page.startsWith("cve:") ? (page.slice(4).split("@")[0] ?? "") : "";
  const [typed, setTyped] = useState(repo);
  // A choice starts the trace at once; there is no second step to confirm it.
  function trace(nextLog: typeof log, nextPage: string) {
    if (nextLog || nextPage) void startTrace({ example: null, log: nextLog, page: nextPage || null });
    else clearTrace();
  }
  function follow(event: FormEvent) {
    event.preventDefault();
    const cve = cveId(typed);
    if (cve) { setTyped(cve); trace(log, `cve:${cve}`); return; }
    const name = repoName(typed);
    if (!name) { toast.error("Give a CVE number, or a public repository on GitHub such as github.com/owner/name."); return; }
    setTyped(name);
    trace(log, `repo:${name}`);
  }
  useEffect(() => {
    const number = wanted ? cveId(wanted) : null;
    if (!source && !wanted) return;
    if (number) void startTrace({ example: null, log: null, page: `cve:${number}` });
    else if (source && SOURCES.has(source)) void startTrace({ example: null, log: null, page: source });
    void navigate({ search: {}, replace: true });
  }, [source, wanted, navigate]);
  async function choose(file: File) {
    if (file.size > MAX_FILE) { toast.error("This file is larger than 2 MB. Export a shorter period."); return; }
    try { trace({ name: file.name, text: await file.text() }, page); } catch { toast.error("The file could not be read"); }
  }
  if (busy) return <Working title="Following the trail" now={`${note}. You can open another page meanwhile.`}><p className="mt-3 text-sm text-muted-foreground">Keep this tab open. A large repository takes about a minute.</p></Working>;
  return (
    <div>
      <PageHero title="Agent Trace">
        {!made && <p>You changed the rule. Did your agent get the message? Follow it from policy to action and see where the trail goes cold. No log? The metadata still talks. We show you what points to an agent, and how sure that is.</p>}
      </PageHero>
      {problem && <p role="alert" className="mb-4 rounded-lg border border-brand/40 bg-card p-4 text-[15px] leading-relaxed">{problem}</p>}
      <div className="page-panels">
        {!made && <WorkspaceFigure workspace="/agent-trace" />}
        {made && !busy && <Result key={made.sha256} trace={made} open={(next) => { setTyped(next.startsWith("repo:") ? next.slice(5) : ""); trace(log, next); }} follow={(name) => trace(log, `cve:${repo}@${name}`)} />}
        <Panel id="trace-start-title" title={made ? "Start another trace" : "Sources"}>
          <div className="sm:grid sm:grid-cols-2 sm:gap-x-8">
            <div>
              <p className="text-sm leading-6 font-medium">Your log <span className="font-normal text-muted-foreground">(recorded activity)</span></p>
              <div className="mt-1.5 flex min-h-11 flex-wrap items-center gap-x-3">
                <label className="inline-flex min-h-11 cursor-pointer items-center rounded-lg action px-4 text-sm font-medium focus-within:ring-3 focus-within:ring-ring">
                  {log ? "Choose another file" : "Choose a file"}
                  <input type="file" accept=".json,.jsonl,.ndjson,.csv,application/json,text/csv" disabled={busy} className="sr-only" onChange={(event) => { const file = event.target.files?.[0]; if (file) void choose(file); event.target.value = ""; }} />
                </label>
                {log && <span className="min-w-0 text-sm break-all">{log.name} <button type="button" disabled={busy} className={link} onClick={() => trace(null, page)}>Remove</button></span>}
              </div>
            </div>
            <div className="max-sm:mt-4">
              <label htmlFor="trace-page" className="block text-sm leading-6 font-medium">Published documentation</label>
              <select id="trace-page" value={repo || page === "linked" ? "" : page} disabled={busy} onChange={(event) => { setTyped(""); trace(log, event.target.value); }} className="mt-1.5 min-h-11 w-full min-w-0 rounded-lg border border-input bg-card px-3 text-sm">
                <option value="">None</option>
                <option value="all">All sources (8 publishers, 15 pages)</option>
                <optgroup label="One publisher">{PUBLISHERS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</optgroup>
                <optgroup label="One page">{PAGES.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</optgroup>
              </select>
            </div>
          </div>
          <form onSubmit={follow} className="mt-4">
            <label htmlFor="trace-repo" className="block text-sm leading-6 font-medium">Vulnerability or public repository</label>
            <div className="sil-front-input mt-1.5 bg-card">
              <input id="trace-repo" type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={300} value={typed} disabled={busy} onChange={(event) => setTyped(event.target.value)} placeholder="CVE-2025-55182 or github.com/owner/name" />
              <button type="submit" disabled={busy || typed.trim() === ""} >Review <ArrowRight size={15} aria-hidden="true" /></button>
            </div>
          </form>
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            Metadata often tells what the text doesn’t. For a CVE: every party, program and run that touched the record, what fell out along the way, and which public projects name it. You choose which project to follow. For a repository: who wrote the work, the agents that run there, what they may change, and where text from outside could steer them.{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => { setTyped(""); trace(log, "linked"); }}>Check all our linked sources</button>
          </p>
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            Compare a log with the published rules. Use a log you’re allowed to read; it stays on this device. Or open an example:{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => void startTrace({ example: "connector", log: { name: "example log", text: example }, page: null })}>blocked connector</button> or{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => void startTrace({ example: "eaiwork", log: { name: "worker-events.jsonl", text: eaiwork }, page: null })}>paused EAIwork mission</button>.
          </p>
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
      </div>
    </div>
  );
}
