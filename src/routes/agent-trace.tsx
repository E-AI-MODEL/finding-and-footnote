import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";
import { z } from "zod";

import { AgentLayers } from "@/components/sil/AgentLayers";
import { ActionBar } from "@/components/sil/ActionBar";
import { TraceSwitch } from "@/components/sil/TraceSwitch";
import { Disclosure } from "@/components/sil/Disclosure";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { Working } from "@/components/sil/Working";
import { linkText } from "@/lib/sil.search";
import { cveId, PAGES, PUBLISHERS, repoName, type TraceRequest } from "@/lib/sil.trace";
import { clearTrace, startTrace, useTrace } from "@/lib/sil.trace.store";
import eaiwork from "@/data/agent-trace-eaiwork.jsonl?raw";
import example from "@/data/agent-trace-example.json?raw";

const SOURCES: ReadonlySet<string> = new Set(["all", ...PUBLISHERS.map(([id]) => id), ...PAGES.map(([id]) => id)]);

export const Route = createFileRoute("/agent-trace")({
  // A link from Discovery names the page to follow. Anything that is not on the fixed list is ignored.
  validateSearch: z.object({ source: z.string().max(60).optional().catch(undefined), cve: z.string().max(20).optional().catch(undefined), run: linkText, from: linkText, item: linkText, view: linkText }),
  head: () => ({
    meta: [
      { title: "Agent Trace | SIL Explorer" },
      { name: "description", content: "See where AI agents were at work on a vulnerability or a GitHub project, and what they did." },
    ],
  }),
  component: AgentTracePage,
});

const MAX_FILE = 2_000_000;
const link = "py-1 font-medium underline underline-offset-4 disabled:opacity-60";

function AgentTracePage() {
  const { source, cve: wanted, run, from: item, ...layer } = Route.useSearch();
  const navigate = Route.useNavigate();
  const { request, note, trace: made, problem, before, from } = useTrace();
  const busy = note !== null;
  const log = request && !request.example ? request.log : null;
  const page = request?.page ?? "";
  const repo = page.startsWith("repo:") ? page.slice(5) : page.startsWith("cve:") ? (page.slice(4).split("@")[0] ?? "") : "";
  const [typed, setTyped] = useState(repo);
  // A choice starts the trace at once; there is no second step to confirm it.
  function trace(nextLog: typeof log, nextPage: string) {
    void navigate({ search: {} });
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
    const origin = run && item ? { run, item } : null;
    const number = wanted ? cveId(wanted) : null;
    if (!source && !wanted) return;
    if (number) void startTrace({ example: null, log: null, page: `cve:${number}` }, origin);
    else if (source && SOURCES.has(source)) void startTrace({ example: null, log: null, page: source }, origin);
    void navigate({ search: {}, replace: true });
  }, [source, wanted, run, item, navigate]);
  function begin(request: TraceRequest) { void navigate({ search: {} }); void startTrace(request); }
  async function choose(file: File) {
    if (file.size > MAX_FILE) { toast.error("This file is larger than 2 MB. Export a shorter period."); return; }
    try { trace({ name: file.name, text: await file.text() }, page); } catch { toast.error("The file could not be read"); }
  }
  if (busy) return <Working title="Following the trail" now={`${note}. You can open another page meanwhile.`}><p className="mt-3 text-sm text-muted-foreground">Keep this tab open. A large repository takes about a minute.</p></Working>;
  if (made && layer.view !== "new") return <AgentLayers key={made.sha256} trace={made} before={before.at(-1)?.trace ?? null} from={from} layer={layer} again={() => void navigate({ search: { view: "new" } })} open={(next) => { setTyped(next.startsWith("repo:") ? next.slice(5) : ""); trace(log, next); }} follow={(name) => trace(log, `cve:${repo}@${name}`)} />;
  return (
    <div>
      <TraceSwitch />
      <PageHero title="Agent Trace"><p>See where AI agents were at work on a vulnerability or a GitHub project, and what they did.</p></PageHero>
      {problem && <p role="alert" className="mb-4 rounded-lg border border-brand/40 bg-card p-4 text-[15px] leading-relaxed">{problem}</p>}
      <div className="page-panels">
        <Panel id="trace-start-title" title={made ? "Start another trace" : "What do you want to check?"}>
          <form onSubmit={follow}>
            <label htmlFor="trace-repo" className="block text-sm leading-6 font-medium">CVE number or public GitHub project</label>
            <div className="sil-front-input mt-1.5 bg-card">
              <input id="trace-repo" type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={300} value={typed} disabled={busy} onChange={(event) => setTyped(event.target.value)} placeholder="CVE-2025-55182" />
              <button type="submit" disabled={busy || typed.trim() === ""} >Review <ArrowRight size={15} aria-hidden="true" /></button>
            </div>
          </form>
          <Disclosure label="Use your own log, or the published rules" className="mt-4" open={log !== null || (page !== "" && repo === "")}>
          <div className="pb-1">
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
          <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
            Your log stays on this device. No log at hand? Open an example:{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => begin({ example: "connector", log: { name: "example log", text: example }, page: null })}>blocked connector</button> or{" "}
            <button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => begin({ example: "eaiwork", log: { name: "worker-events.jsonl", text: eaiwork }, page: null })}>paused EAIwork mission</button>.
          </p>
          <p className="text-sm"><button type="button" disabled={busy} className={`${link} text-foreground`} onClick={() => { setTyped(""); trace(log, "linked"); }}>Check all our linked sources</button></p>
          </div>
          <Disclosure label="What a log needs" className="mt-2">
            <div className="space-y-2 pb-3 text-sm leading-relaxed">
              <p>Each entry needs a time and an action. The rest makes the trace sharper: <span className="font-mono text-[13px]">step, agent, target, scope, source, result, actor, task, parent, policy, mission, effect</span>.</p>
              <p>The shortest way to write one is CSV: the field names once at the top, then one line per event. Leave long output out and keep its file name or hash instead.</p>
              <p>For a stop, <span className="font-mono text-[13px]">effect</span> says what it does: refuse new work, reject results or stop running work.</p>
              <p>The log of EAIwork (worker-events.jsonl) is read as it is. Its chain is checked first.</p>
              <p>Set <span className="font-mono text-[13px]">step</span> to policy, start, handoff, check or action. Without it the words of the action decide, and the trace shows which word that was. Common names from audit exports, such as CreationTime, Operation and UserId, are recognised.</p>
              <p>An entry that cannot be placed is listed with the reason. It is not left out.</p>
            </div>
          </Disclosure>
          </Disclosure>
        </Panel>
        {made && <ActionBar back={{}} label="Last trace" />}
      </div>
    </div>
  );
}
