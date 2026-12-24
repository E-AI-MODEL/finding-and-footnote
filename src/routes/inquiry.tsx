import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ArrowRight, LoaderCircle } from "lucide-react";
import { NuggetBody } from "@/components/sil/NuggetBody";
import type { Nugget } from "@/lib/sil.alert";
import { LiveRun } from "@/components/sil/LiveRun";
import { deferredTasks, sameKind } from "@/lib/sil.groups";
import { CarriedView } from "@/components/sil/CarriedView";
import { GoldView } from "@/components/sil/GoldView";
import { HighAlert } from "@/components/sil/HighAlert";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { CredentialCheck } from "@/components/sil/CredentialCheck";
import { Disclosure } from "@/components/sil/Disclosure";
import { ResearchRounds } from "@/components/sil/ResearchRounds";
import { toast } from "sonner";
import { ExportPage } from "@/components/sil/AuditDetails";
import { cancelRun, forgetQuestions, getRunResult, listRuns, startRun, waitingQuestions } from "@/lib/sil.engine";
import { emptyInquiryLog, inquiryStatus, matchesInquiryAgent, readInquiryLog, reviewInquiry, rememberInquiryFinding, reviewStatusSchema, type InquiryEntry, type InquiryStatus } from "@/lib/sil.inquiry";
import { endedText, isActive, PROBLEM } from "@/lib/sil.labels";
import { verifyAuditDigest } from "@/lib/sil.report";
import type { Finding } from "@/lib/sil.schema";
import { deliverFile } from "@/lib/sil.actions";

export const Route = createFileRoute("/inquiry")({ head: () => ({meta: [{title: "Agent Discovery | SIL Explorer"}]}), component: InquiryBoard });
const statusTone: Record<InquiryStatus, string> = {
  open: "border-brand/25 bg-brand-soft text-brand",
  unconfirmed: "border-input bg-secondary text-foreground",
  confirmed: "border-brand/25 bg-brand-soft text-brand",
  refuted: "border-destructive/25 bg-card text-destructive",
  deferred: "border-input bg-secondary text-muted-foreground",
};
const isNugget = (origin: string) => origin.startsWith("nugget_");
const isAgent = (origin: string) => origin.startsWith("agent_");
/** The engine writes these three parts in this fixed order: attention from others first, then the reason, then the harmless explanation. */
const nuggetParts = (text: string): [string, string][] | null => {
  const m = /Others: (.+) Why it matters: (.+) Harmless if: (.+)$/s.exec(text);
  return m ? [["Are we the only ones?", m[1] ?? ""], ["Why it matters", m[2] ?? ""], ["Harmless if", m[3] ?? ""]] : null;
};
const labels = { temporal_loss: "Temporal loss", semantic_loss: "Semantic loss", instruction_loss: "Instruction loss", representation_divergence: "Representation divergence", delivery_gap: "Delivery gap" };

/** The readable page of a pinned raw file on GitHub. */
const pageUrl = (url: string) => url.replace(/^https:\/\/raw\.githubusercontent\.com\/([^/]+\/[^/]+)\/([0-9a-f]{40})\//, "https://github.com/$1/blob/$2/");

function InquiryCard({ entry, runs, evidence, found, waits, refresh }: { entry: InquiryEntry; waits: string | undefined; found: Nugget | undefined; evidence: Finding["evidence"]; runs: {id: string; label: string}[]; refresh: () => Promise<unknown> }) {
  const q = entry.item;
  const [status, setStatus] = useState<InquiryStatus>(inquiryStatus(entry));
  const [note, setNote] = useState("");
  const [evidenceId, setEvidenceId] = useState("");
  const [saving, setSaving] = useState(false);
  async function saveReview() {
    setSaving(true);
    try {
      const evidence = evidenceId ? await getRunResult({data: {id: evidenceId}}) : null;
      await reviewInquiry(q.id, status, note, evidence?.ok ? evidence.data.finding ?? undefined : undefined);
      setNote(""); await refresh();
    } catch (error) { toast.error(error instanceof Error ? error.message : "Review could not be saved"); }
    finally { setSaving(false); }
  }
  const review = inquiryStatus(entry);
  const agentPage = isAgent(q.origin);
  const versions = agentPage ? evidence.filter(e => q.evidence_refs.includes(e.ref)).toSorted((a, b) => (a.version_at ?? "").localeCompare(b.version_at ?? "")) : [];
  const nugget = isNugget(q.origin) ? nuggetParts(q.hypothesis) : null;
  return <article className="min-w-0 overflow-clip rounded-lg border border-input/70 bg-card">
    <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-secondary px-4 py-2.5">
      <h3 className="min-w-0 break-words font-mono text-sm font-medium text-brand">{q.subject ?? "Source or method question"}</h3>
      <span className={`rounded-lg border px-2.5 py-1 text-xs font-medium capitalize ${statusTone[review]}`}>{review}</span>
    </div>
    <div className="space-y-4 p-4">
    <p className="break-words text-base font-medium leading-snug">{q.open_question}</p>
    {found && <NuggetBody nugget={found} />}
    <dl className="space-y-3 break-words text-sm leading-relaxed">
      {nugget ? <div className="grid gap-2 sm:grid-cols-3">{nugget.map(([label, text]) => <div key={label} className="tile"><dt className="font-medium">{label}</dt><dd className="mt-1 text-muted-foreground">{text}</dd></div>)}</div> : <div><dt className="font-medium">Hypothesis</dt><dd className="mt-1 text-muted-foreground">{q.hypothesis}</dd></div>}
      <div className="rounded-lg border border-primary/25 bg-brand-soft px-3 py-3"><dt className="font-semibold">Next verification step</dt><dd className="mt-1">{q.next_step}</dd></div>
    </dl>
    <div className="flex flex-wrap gap-2 border-t pt-3 text-sm font-medium text-brand">{q.subject && !agentPage && <Link to="/trace" search={waits ? {q: q.subject, gap: waits} : {q: q.subject}} className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand/30 px-3 hover:bg-brand-soft">{waits ? "Trace this question" : "Trace this record"} <ArrowRight className="size-3.5" aria-hidden="true" /></Link>}
      {agentPage && q.subject && <Link to="/agent-trace" search={{source: q.subject}} className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand/30 px-3 hover:bg-brand-soft">Follow in Agent Trace <ArrowRight className="size-3.5" aria-hidden="true" /></Link>}
      {versions.map((e, i) => <a key={e.ref} href={pageUrl(e.source_url)} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-9 items-center gap-1 rounded-lg border px-3 hover:bg-secondary">{i === 0 ? "Page before" : "Page after"}, {e.version_at?.slice(0, 10)}<span className="sr-only"> (opens in a new window)</span></a>)}
      <Link to="/result/$id" params={{id: entry.run_id}} className="inline-flex min-h-9 items-center gap-1 rounded-lg border px-3 hover:bg-secondary">Open the run result <ArrowRight className="size-3.5" aria-hidden="true" /></Link></div>
    <Disclosure label="Evidence and review history" className="border-t pt-1 text-sm text-muted-foreground">
      <div className="flex flex-wrap gap-1.5 text-xs">
      <span className="rounded-md bg-secondary px-2 py-1 capitalize">{q.origin.replaceAll("_", " ")}</span>
      {q.loss_form && <span className="rounded-md border border-brand/30 bg-brand-soft px-2 py-1 font-medium text-brand">{labels[q.loss_form]} candidate</span>}
      {q.related_phenomenon && <span className="rounded-md border px-2 py-1">{labels[q.related_phenomenon]}</span>}
      </div>
      <dl className="mt-3 grid gap-3 sm:grid-cols-2">
        <div><dt className="text-xs font-medium text-muted-foreground">Evidence status now</dt><dd className="mt-0.5">{q.evidence_status_now.replaceAll("_", " ")}</dd></div>
        <div><dt className="text-xs font-medium text-muted-foreground">Expected evidence</dt><dd className="mt-0.5">{q.expected_evidence.replaceAll("_", " ")}</dd></div>
        <div><dt className="text-xs font-medium text-muted-foreground">Chain functions</dt><dd className="mt-0.5 font-mono text-xs">{q.chain_positions.join(", ") || "Not established"}</dd></div>
        <div><dt className="text-xs font-medium text-muted-foreground">Loss established by this run</dt><dd className="mt-0.5 font-medium">No</dd></div>
      </dl>
      <p className="mt-2 break-all">Origin: {q.origin_id}</p><p>{q.basis_ids.length} journal basis IDs · {q.seed_ids.length} native seed candidates · {q.evidence_refs.length} exported evidence references</p>
      <ul className="mt-2 list-disc pl-5">{entry.history.map((event, index) => <li key={`${event.at}-${index}`}>{event.status} · {event.at.slice(0, 10)} · {event.note}{event.evidence_run && ` · Evidence run ${event.evidence_run}`}</li>)}</ul>
    </Disclosure>
    <Disclosure label="Record review outcome" className="border-t pt-1 text-sm">
      <div className="mt-2 grid gap-2"><label>Status <select className="ml-2 rounded border bg-background p-1" value={status} onChange={event => {const parsed = reviewStatusSchema.safeParse(event.target.value); if (parsed.success) setStatus(parsed.data)}}>{reviewStatusSchema.options.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Verification result <select className="mt-1 block w-full rounded border bg-background p-2" value={evidenceId} onChange={e => setEvidenceId(e.target.value)}><option value="">No separate result selected</option>{runs.filter(r => r.id !== entry.run_id).map(r => <option key={r.id} value={r.id}>{r.label}</option>)}</select></label>
      <label>Review note<textarea className="mt-1 block w-full rounded border bg-background p-2" value={note} maxLength={2000} onChange={e => setNote(e.target.value)} /></label>
      <p className="text-xs text-muted-foreground">Confirmed and refuted are reviewer decisions, requiring a separate verified investigation of the same subject. They do not automatically establish a SIL loss.</p>
      <button className="w-fit rounded-lg bg-brand px-4 py-2 font-medium text-brand-foreground disabled:opacity-50" disabled={saving || !note.trim()} onClick={() => {void saveReview()}}>Save review</button></div>
    </Disclosure>
    </div>
  </article>;
}

function InquiryBoard() {
  const client = useQueryClient();
  const [days, setDays] = useState<3 | 7 | 30>(3);
  const [starting, setStarting] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [filter, setFilter] = useState<InquiryStatus | "all">("all");
  const [agent, setAgent] = useState("");
  const runs = useQuery({queryKey: ["runs"], queryFn: listRuns, refetchInterval: 2000});
  const current = runs.data?.ok ? runs.data.data.runs : [];
  const busy = current.find(isActive);
  const latest = current.find(r => r.scope.mode === "inquiry");
  // The log is read in full each time, so it is only polled while a run can still add to it.
  const pending = Boolean(latest && (isActive(latest) || latest.final_available));
  const log = useQuery({queryKey: ["inquiry-log"], queryFn: readInquiryLog,
    refetchInterval: query => pending && !query.state.data?.findings.some(f => f.run_id === latest?.id) ? 3000 : false});
  const board = log.data ?? emptyInquiryLog;
  const waiting = useQuery({queryKey: ["waiting-questions", latest?.id, latest?.state, board.entries.reduce((n, e) => n + e.history.length, 0)], queryFn: waitingQuestions});
  const agentMatches = board.entries.filter(e => matchesInquiryAgent(e.item, agent));
  const filtered = agentMatches.filter(e => filter === "all" || inquiryStatus(e) === filter);
  const nuggets = filtered.filter(e => isNugget(e.item.origin));
  const aboutAgents = filtered.filter(e => isAgent(e.item.origin));
  const questions = filtered.filter(e => !isNugget(e.item.origin) && !isAgent(e.item.origin));
  const kinds = sameKind(questions, e => e.item);
  const recent = board.findings.filter(f => f.inquiry).toSorted((a, b) => b.observed_at.localeCompare(a.observed_at))[0];
  // A high alert shows as soon as the interim result holds it, not only when the run is done.
  const running = busy?.scope.mode === "inquiry" && busy.partial_available ? busy : undefined;
  const interim = useQuery({queryKey: ["run", running?.id, "alert", running?.progress.requests], enabled: Boolean(running),
    queryFn: () => getRunResult({data: {id: running?.id ?? ""}}), placeholderData: previous => previous});
  const alerting = running ? (interim.data?.ok ? interim.data.data.finding : null) : recent;
  // Three or more of the same kind fold under one heading; the first one shows what they are about.
  const group = (same: InquiryEntry[]) => same.length < 3 ? same.map(card) :
    <Disclosure key={same[0]?.item.id ?? ""} label={<span><span className="font-semibold">{same.length} similar {same[0]?.item.origin === "nugget_email" ? "e-mail addresses" : "questions"}</span><span className="mt-0.5 block font-normal text-muted-foreground">{same[0]?.item.open_question}</span></span>} className="rounded-lg border border-input/70 bg-secondary p-1">
      <div className="space-y-4 p-2">{same.map(card)}</div>
    </Disclosure>;
  const card = (entry: InquiryEntry) => <InquiryCard key={entry.item.id} entry={entry} waits={waiting.data?.questions.find(q => q.question === entry.item.open_question)?.gap} evidence={board.findings.find(f => f.run_id === entry.run_id)?.evidence ?? []} found={board.findings.find(f => f.run_id === entry.run_id)?.nuggets?.find(n => n.question === entry.item.open_question)} runs={current.filter(r => r.final_available && (r.scope.mode !== "inquiry" || entry.item.origin.startsWith("agent_"))).map(r => ({id:r.id,label:`${r.scope.identifiers.join(", ") || r.scope.keywords.join(", ") || (r.scope.mode === "inquiry" ? "Agent Discovery" : "Signal Trace")} · ${r.created_at.slice(0, 10)}`}))} refresh={log.refetch}/>;
  async function start() {
    setStarting(true);
    try {const answer = await startRun({data: {question: "", inquiryDays: days}}); if (!answer.ok) toast.error(PROBLEM[answer.problem]); await client.invalidateQueries({queryKey: ["runs"]});}
    catch {toast.error("Agent Discovery could not start");} finally {setStarting(false);}
  }
  async function recover() {
    if (!latest?.final_available) return;
    try {const result = await getRunResult({data: {id: latest.id}}); if (result.ok && result.data.finding?.inquiry) await rememberInquiryFinding(result.data.finding); await log.refetch();}
    catch {toast.error("The result could not be saved");}
  }
  async function exportBoard() {
    try {if (!await Promise.all(board.findings.map(verifyAuditDigest)).then(all => all.every(Boolean))) throw new Error("Digest mismatch");
      await deliverFile(new Blob([JSON.stringify({schema: "sil-explorer/inquiry-log/v1", ...board}, null, 2)], {type: "application/json;charset=utf-8"}), "sil-explorer-agent-discovery.json");}
    catch {toast.error("Export refused: verification failed or export unavailable");}
  }
  return <div>
    <PageHero title="Discovery">
      <p>What did you miss this week? Records change after they’re published, and nobody sends you a memo. Discovery finds the changes and the questions they leave open.</p>
    </PageHero>
    <div className="page-panels">
    {alerting && <HighAlert finding={alerting} />}
    <Panel id="start-title" title="Start a discovery">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <fieldset className="w-full min-w-0 sm:w-auto">
          <legend className="mb-2 text-xs font-medium text-muted-foreground">Time period</legend>
          <div className="grid grid-cols-3 divide-x divide-input overflow-hidden rounded-lg border border-input bg-card">
            {([3, 7, 30] as const).map(n => <button key={n} type="button" aria-pressed={days === n} disabled={starting || Boolean(busy)} onClick={() => setDays(n)} className={`min-h-12 px-1 text-sm font-medium transition-colors sm:px-4 disabled:opacity-65 ${days === n ? "bg-brand text-brand-foreground" : "hover:bg-accent"}`}>{n === 3 ? "72 hours" : `${n} days`}</button>)}
          </div>
        </fieldset>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <button type="button" disabled={starting || Boolean(busy)} className="inline-flex min-h-12 flex-1 items-center justify-center gap-2 rounded-xl bg-brand px-5 py-3 text-sm font-semibold text-brand-foreground hover:bg-brand/90 disabled:opacity-65 sm:flex-none" onClick={() => {void start()}}>
            {starting || busy?.scope.mode === "inquiry" ? <LoaderCircle className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
            {starting ? "Starting…" : busy?.scope.mode === "inquiry" ? "Discovery running" : "Start discovery"}
          </button>
          {busy?.scope.mode === "inquiry" && <button type="button" className="min-h-12 rounded-xl border bg-card px-4 py-2 text-sm font-medium" onClick={() => {void cancelRun({data: {id: busy.id}}).then(() => client.invalidateQueries({queryKey: ["runs"]})).catch(() => toast.error("Cancellation failed"))}}>Cancel</button>}
        </div>
      </div>
      {waiting.data && !busy && <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
        {waiting.data.questions.length === 1 ? "1 open question" : `${waiting.data.questions.length} open questions`} from {waiting.data.since.slice(0, 10)} {waiting.data.questions.length === 1 ? "goes" : "go"} along with the next run.{" "}
        <button type="button" className="font-medium text-brand underline underline-offset-4" onClick={() => {void forgetQuestions().then(() => waiting.refetch()).catch(() => toast.error("The questions could not be removed"))}}>Start without them</button>
      </p>}
      {busy?.scope.mode === "inquiry" && <div className="mt-5 rounded-2xl border bg-card p-3 sm:p-4">
        <p role="status" className="font-medium">{busy.phase_label}</p>
        <LiveRun run={busy} />
        <ResearchRounds round={busy.progress.round} />
        <dl className="mt-4 grid grid-cols-3 gap-2 text-xs text-muted-foreground">
          {([["Requests", `${busy.progress.requests}/180`], ["Records", busy.progress.records], ["Comparisons", busy.progress.comparisons]] as const).map(([label, value]) => <div key={label} className="min-w-0 rounded-lg bg-secondary px-2 py-2 sm:px-3"><dd className="font-mono text-base font-medium text-foreground tabular-nums">{value}</dd><dt className="mt-0.5">{label}</dt></div>)}
        </dl>
        <p className="mt-3 text-xs text-muted-foreground">You can open other pages here. Closing or reloading this tab stops the run. 180 requests is the most it may use, not a goal.</p>
      </div>}
      {busy && busy.scope.mode !== "inquiry" && <p role="status" className="mt-4 text-sm">A Signal Trace check is running. <Link to="/result/$id" params={{id: busy.id}} className="font-medium underline">Open it</Link></p>}
      {latest && !busy && <div className="mt-4 border-t pt-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground">Latest run: <span className={`font-medium capitalize ${latest.state === "failed" || latest.state === "interrupted" ? "text-destructive" : "text-foreground"}`}>{latest.state}</span></span>
          <Link to="/result/$id" params={{id: latest.id}} className="inline-flex items-center gap-1 font-medium text-brand underline underline-offset-4">{latest.final_available ? "Research result" : latest.partial_available ? "Open interim result" : "Run details"} <ArrowRight className="size-3.5" aria-hidden="true" /></Link>
          {latest.final_available && !board.findings.some(f => f.run_id === latest.id) && <button className="underline" onClick={() => {void recover()}}>Load saved result</button>}
        </div>
        {(latest.state === "failed" || latest.state === "interrupted") && <p role="alert" className="mt-2 text-sm text-muted-foreground">
          {latest.outcome === "timeout"
            ? latest.phase === "queued" ? "The browser engine did not finish starting in time. " : "The run exceeded the browser time limit. "
            : latest.state === "interrupted" ? `${endedText(latest).text} ` : "The run did not finish. "}
          When the run stopped: {latest.phase_label}, {latest.progress.requests} requests, {latest.progress.comparisons} comparisons. {latest.partial_available ? "Only an interim result is available." : "No interim result is available."}
        </p>}
      </div>}
    </Panel>
    {recent && !running && <GoldView finding={recent} research />}
    {recent?.inquiry && <Disclosure label="Latest saved run details" className="panel p-1.5">
      <div className="px-2 pb-2">
      <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {([["Drafted", recent.inquiry.evaluated], ["Candidates", recent.inquiry.candidates], ["Deferred by limit", recent.inquiry.omitted_by_budget], ["Requests", `${recent.inquiry.requests}/${recent.inquiry.request_limit}`]] as const).map(([label, value]) => <div key={label} className="rounded-lg bg-secondary p-2.5"><dd className="font-mono text-lg font-medium tabular-nums">{value}</dd><dt className="text-xs text-muted-foreground">{label}</dt></div>)}
      </dl>
      <p className="mt-3 text-sm text-muted-foreground">Stop reason: {recent.inquiry.stop_reason.replaceAll("_", " ")}</p>
      <Disclosure className="mt-2 text-sm" label={`Deferred candidates (${recent.inquiry.deferred.length})`}><ul className="mt-1 list-disc pl-5">{recent.inquiry.deferred.map(i => <li key={i.id}>{i.subject ?? "Source question"}: {i.question}</li>)}</ul></Disclosure>
      <Disclosure className="mt-2 text-sm" label={`Deferred research tasks (${deferredTasks(recent.inquiry.deferred_tasks).length})`}><ul className="mt-1 list-disc pl-5">{deferredTasks(recent.inquiry.deferred_tasks).map((line) => <li key={line}>{line}</li>)}</ul></Disclosure>
      </div>
    </Disclosure>}
    {recent && !running && <CarriedView finding={recent} />}
    <Panel id="inquiry-board-title" title="Open questions" aside={<span aria-live="polite">{questions.length} {questions.length === 1 ? "question" : "questions"}</span>}>
      <div className="space-y-4">
      {board.entries.length > 0 && <Disclosure label={agent || filter !== "all" ? "Filter questions (active)" : "Filter questions"} className="tile !p-1">
        <div className="space-y-3 px-2 pb-3">
          <div>
            <label htmlFor="inquiry-agent" className="text-sm font-medium">Agent or platform name</label>
            <div className="mt-1 flex gap-2">
              <input id="inquiry-agent" type="search" value={agent} maxLength={100} aria-describedby="inquiry-agent-help"
                onChange={event => {setAgent(event.target.value); setShowAll(false)}} placeholder="e.g. Copilot"
                className="min-h-11 w-full min-w-0 rounded-lg border bg-background px-3 text-sm focus-visible:outline-2 focus-visible:outline-brand" />
              {agent && <button type="button" className="min-h-11 rounded-lg border px-3 text-sm" onClick={() => setAgent("")}>Clear</button>}
            </div>
            <p id="inquiry-agent-help" className="mt-1 text-xs text-muted-foreground">Matches words in saved questions only. It does not start a search or verify agent activity.</p>
          </div>
          <div role="group" aria-label="Filter by review status" className="flex flex-wrap gap-1.5">
            {(["all", ...reviewStatusSchema.options] as const).map(value => <button key={value} type="button" aria-pressed={filter === value} onClick={() => {setFilter(value); setShowAll(false)}} className={`min-h-9 rounded-lg border px-3 text-xs font-medium capitalize ${filter === value ? "border-brand bg-brand text-brand-foreground" : "bg-card hover:bg-accent"}`}>{value} <span className="ml-0.5 font-mono">{value === "all" ? agentMatches.length : agentMatches.filter(e => inquiryStatus(e) === value).length}</span></button>)}
          </div>
        </div>
      </Disclosure>}
      {log.isError && <p role="alert">The saved questions on this device could not be read.</p>}
      {!log.isError && !log.isPending && !questions.length && !busy && <div className="tile text-center !p-6">
        <h3 className="font-semibold">{board.entries.length ? "No matching questions" : "No questions yet"}</h3>
        <p className="mx-auto mt-1 max-w-xs text-sm text-muted-foreground">{board.entries.length ? "Try a different name or review status." : "Choose a research window and start. Questions and reviewed outcomes appear here."}</p>
      </div>}
      {busy?.scope.mode === "inquiry" && !questions.length && <p className="text-sm text-muted-foreground">The questions appear here when the run is done.</p>}
      {(showAll ? kinds : kinds.slice(0, 10)).map(group)}
      {!showAll && kinds.length > 10 && <button className="min-h-11 rounded-lg border px-4 py-2" onClick={() => setShowAll(true)}>Show all {questions.length} questions</button>}
      </div>
    </Panel>
    {aboutAgents.length > 0 && <Disclosure label={`Changed pages about AI products (${aboutAgents.length})`} className="panel p-1.5">
      <div className="px-2 pb-2">
        <p className="mt-2 mb-4 text-sm leading-relaxed text-muted-foreground">New or changed sentences on the public pages of AI makers, such as a changelog. Ordinary news of the maker, not a gap between security records.</p>
        <div className="space-y-4">{sameKind(aboutAgents, e => e.item).map(group)}</div>
      </div>
    </Disclosure>}
    {nuggets.length > 0 && <Disclosure label={`Unusual text in the sources (${nuggets.length})`} className="panel p-1.5">
      <div className="px-2 pb-2">
        <p className="mt-2 mb-4 text-sm leading-relaxed text-muted-foreground">Text that nobody asked for, such as a command, a key or an e-mail address. A reason to look, not proof of an attack or a leak.</p>
        <div className="space-y-4">{sameKind(nuggets, e => e.item).map(group)}</div>
      </div>
    </Disclosure>}
    <CredentialCheck />
    <ExportPage name="inquiry" disabled={log.isError || !board.findings.length} onExport={() => {void exportBoard()}}/>
    </div>
  </div>;
}
