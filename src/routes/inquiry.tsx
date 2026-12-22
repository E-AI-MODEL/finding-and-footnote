import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ArrowRight, Compass, LoaderCircle } from "lucide-react";
import { Disclosure } from "@/components/sil/Disclosure";
import { ResearchModeNav } from "@/components/sil/ResearchModeNav";
import { ResearchRounds } from "@/components/sil/ResearchRounds";
import { toast } from "sonner";
import { ExportPage } from "@/components/sil/AuditDetails";
import { cancelRun, getRunResult, listRuns, startRun } from "@/lib/sil.engine";
import { emptyInquiryLog, inquiryStatus, matchesInquiryAgent, readInquiryLog, reviewInquiry, rememberInquiryFinding, reviewStatusSchema, type InquiryEntry, type InquiryStatus } from "@/lib/sil.inquiry";
import { isActive, PROBLEM } from "@/lib/sil.labels";
import { verifyAuditDigest } from "@/lib/sil.report";
import { deliverFile } from "@/lib/sil.actions";

export const Route = createFileRoute("/inquiry")({ head: () => ({meta: [{title: "Inquiry | SIL Explorer"}]}), component: InquiryBoard });
const statusTone: Record<InquiryStatus, string> = {
  open: "border-brand/25 bg-brand-soft text-brand",
  unconfirmed: "border-input bg-secondary text-foreground",
  confirmed: "border-brand/25 bg-brand-soft text-brand",
  refuted: "border-destructive/25 bg-card text-destructive",
  deferred: "border-input bg-secondary text-muted-foreground",
};
const labels = { temporal_loss: "Temporal loss", semantic_loss: "Semantic loss", instruction_loss: "Instruction loss", representation_divergence: "Representation divergence", delivery_gap: "Delivery gap" };

function InquiryCard({ entry, runs, refresh }: { entry: InquiryEntry; runs: {id: string; label: string}[]; refresh: () => Promise<unknown> }) {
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
  return <article className="inquiry-card min-w-0 space-y-4 rounded-2xl border p-4 sm:p-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="min-w-0 break-words font-mono text-sm font-medium text-brand">{q.subject ?? "Source or method question"}</h3>
      <span className={`rounded-full border px-2.5 py-1 text-xs font-medium capitalize ${statusTone[review]}`}>{review}</span>
    </div>
    <p className="break-words text-lg font-semibold leading-snug tracking-tight">{q.open_question}</p>
    <dl className="space-y-3 break-words text-sm leading-relaxed">
      <div><dt className="font-medium">Hypothesis</dt><dd className="mt-1 text-muted-foreground">{q.hypothesis}</dd></div>
      <div className="inquiry-next rounded-lg px-3 py-3"><dt className="flex items-center gap-2 font-semibold"><ArrowRight className="size-4 shrink-0 text-brand" aria-hidden="true" />Next verification step</dt><dd className="mt-1">{q.next_step}</dd></div>
    </dl>
    <div className="flex flex-wrap gap-2 border-t pt-3 text-sm font-medium text-brand">{q.subject && <Link to="/" search={{q: q.subject}} className="inline-flex min-h-9 items-center gap-1 rounded-full border border-brand/30 px-3 hover:bg-brand-soft">Investigate subject <ArrowRight className="size-3.5" aria-hidden="true" /></Link>}
      <Link to="/result/$id" params={{id: entry.run_id}} className="inline-flex min-h-9 items-center gap-1 rounded-full border px-3 hover:bg-secondary">Open verified research result <ArrowRight className="size-3.5" aria-hidden="true" /></Link></div>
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
        <div><dt className="text-xs font-medium text-muted-foreground">Loss established by inquiry</dt><dd className="mt-0.5 font-medium">No</dd></div>
      </dl>
      <p className="mt-2 break-all">Origin: {q.origin_id}</p><p>{q.basis_ids.length} journal basis IDs · {q.seed_ids.length} native seed candidates · {q.evidence_refs.length} exported evidence references</p>
      <ul className="mt-2 list-disc pl-5">{entry.history.map((event, index) => <li key={`${event.at}-${index}`}>{event.status} · {event.at.slice(0, 10)} · {event.note}{event.evidence_run && ` · Evidence run ${event.evidence_run}`}</li>)}</ul>
    </Disclosure>
    <Disclosure label="Record review outcome" className="border-t pt-1 text-sm">
      <div className="mt-2 grid gap-2"><label>Status <select className="ml-2 rounded border bg-background p-1" value={status} onChange={event => {const parsed = reviewStatusSchema.safeParse(event.target.value); if (parsed.success) setStatus(parsed.data)}}>{reviewStatusSchema.options.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Verification result <select className="mt-1 block w-full rounded border bg-background p-2" value={evidenceId} onChange={e => setEvidenceId(e.target.value)}><option value="">No separate result selected</option>{runs.filter(r => r.id !== entry.run_id).map(r => <option key={r.id} value={r.id}>{r.label}</option>)}</select></label>
      <label>Review note<textarea className="mt-1 block w-full rounded border bg-background p-2" value={note} maxLength={2000} onChange={e => setNote(e.target.value)} /></label>
      <p className="text-xs text-muted-foreground">Confirmed and refuted are reviewer decisions, requiring a separate verified investigation of the same subject. They do not automatically establish a SIL loss.</p>
      <button className="w-fit rounded-full bg-brand px-4 py-2 font-medium text-brand-foreground disabled:opacity-50" disabled={saving || !note.trim()} onClick={() => {void saveReview()}}>Save review</button></div>
    </Disclosure>
  </article>;
}

function InquiryBoard() {
  const client = useQueryClient();
  const [days, setDays] = useState<3 | 7 | 30>(3);
  const [starting, setStarting] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [filter, setFilter] = useState<InquiryStatus | "all">("all");
  const [agent, setAgent] = useState("");
  const log = useQuery({queryKey: ["inquiry-log"], queryFn: readInquiryLog, refetchInterval: 3000});
  const runs = useQuery({queryKey: ["runs"], queryFn: listRuns, refetchInterval: 2000});
  const current = runs.data?.ok ? runs.data.data.runs : [];
  const busy = current.find(isActive);
  const latest = current.find(r => r.scope.mode === "inquiry");
  const board = log.data ?? emptyInquiryLog;
  const agentMatches = board.entries.filter(e => matchesInquiryAgent(e.item, agent));
  const filtered = agentMatches.filter(e => filter === "all" || inquiryStatus(e) === filter);
  const recent = board.findings.filter(f => f.inquiry).toSorted((a, b) => b.observed_at.localeCompare(a.observed_at))[0];
  async function start() {
    setStarting(true);
    try {const answer = await startRun({data: {question: "", inquiryDays: days}}); if (!answer.ok) toast.error(PROBLEM[answer.problem]); await client.invalidateQueries({queryKey: ["runs"]});}
    catch {toast.error("Inquiry could not start");} finally {setStarting(false);}
  }
  async function recover() {
    if (!latest?.final_available) return;
    try {const result = await getRunResult({data: {id: latest.id}}); if (result.ok && result.data.finding?.inquiry) await rememberInquiryFinding(result.data.finding); await log.refetch();}
    catch {toast.error("Inquiry could not be saved");}
  }
  async function exportBoard() {
    try {if (!await Promise.all(board.findings.map(verifyAuditDigest)).then(all => all.every(Boolean))) throw new Error("Digest mismatch");
      await deliverFile(new Blob([JSON.stringify({schema: "sil-explorer/inquiry-log/v1", ...board}, null, 2)], {type: "application/json;charset=utf-8"}), "sil-explorer-inquiry.json");}
    catch {toast.error("Inquiry export refused: verification failed or export unavailable");}
  }
  return <div className="mx-auto max-w-3xl space-y-5 pt-7 sm:pt-12">
    <ResearchModeNav mode="inquiry" />
    <header>
      <h1 className="text-4xl font-semibold tracking-tight text-brand sm:text-5xl">Inquiry</h1>
      <p className="mt-2 max-w-xl text-base leading-relaxed text-muted-foreground">Explore recent changes in public records. Review open questions before treating them as findings.</p>
    </header>
    <section aria-label="Start a research inquiry" className="inquiry-launch rounded-3xl border p-4 sm:p-6">
      <div className="flex items-start gap-3">
        <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-brand text-brand-foreground"><Compass className="size-5" aria-hidden="true" /></span>
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Explore the recent record</h2>
          <p className="mt-0.5 text-sm text-muted-foreground">Look for changes, gaps and questions that warrant verification.</p>
        </div>
      </div>
      <div className="mt-5 flex flex-wrap items-end justify-between gap-3">
        <fieldset className="w-full min-w-0 sm:w-auto">
          <legend className="mb-2 text-xs font-medium text-muted-foreground">Research window</legend>
          <div className="grid grid-cols-3 gap-1 rounded-xl border bg-card p-1">
            {([3, 7, 30] as const).map(n => <button key={n} type="button" aria-pressed={days === n} disabled={starting || Boolean(busy)} onClick={() => setDays(n)} className={`min-h-10 rounded-lg px-3 text-sm font-medium whitespace-nowrap transition-colors disabled:opacity-65 ${days === n ? "bg-brand text-brand-foreground" : "hover:bg-accent"}`}>{n === 3 ? "72 hours" : `${n} days`}</button>)}
          </div>
        </fieldset>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <button type="button" disabled={starting || Boolean(busy)} className="inline-flex min-h-12 flex-1 items-center justify-center gap-2 rounded-xl bg-brand px-5 py-3 text-sm font-semibold text-brand-foreground hover:bg-brand/90 disabled:opacity-65 sm:flex-none" onClick={() => {void start()}}>
            {starting || busy?.scope.mode === "inquiry" ? <LoaderCircle className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <Compass className="size-4" aria-hidden="true" />}
            {starting ? "Starting…" : busy?.scope.mode === "inquiry" ? "Inquiry running" : "Start Inquiry"}
          </button>
          {busy?.scope.mode === "inquiry" && <button type="button" className="min-h-12 rounded-xl border bg-card px-4 py-2 text-sm font-medium" onClick={() => {void cancelRun({data: {id: busy.id}}).then(() => client.invalidateQueries({queryKey: ["runs"]})).catch(() => toast.error("Cancellation failed"))}}>Cancel</button>}
        </div>
      </div>
      {busy?.scope.mode === "inquiry" && <div className="mt-5 rounded-2xl border bg-card p-3 sm:p-4">
        <p role="status" className="font-medium">{busy.phase_label}</p>
        <ResearchRounds round={busy.progress.round} />
        <dl className="mt-4 grid grid-cols-3 gap-2 text-xs text-muted-foreground">
          {([["Requests", `${busy.progress.requests}/180`], ["Records", busy.progress.records], ["Comparisons", busy.progress.comparisons]] as const).map(([label, value]) => <div key={label} className="min-w-0 rounded-lg bg-secondary px-2 py-2 sm:px-3"><dd className="font-mono text-base font-medium text-foreground tabular-nums">{value}</dd><dt className="mt-0.5">{label}</dt></div>)}
        </dl>
        <p className="mt-3 text-xs text-muted-foreground">The engine may stop before all three rounds are used.</p>
      </div>}
      {busy && busy.scope.mode !== "inquiry" && <p role="status" className="mt-4 text-sm">An investigation is in progress. <Link to="/result/$id" params={{id: busy.id}} className="font-medium underline">Open investigation</Link></p>}
      {latest && !busy && <div className="mt-4 border-t pt-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground">Latest run: <span className={`font-medium capitalize ${latest.state === "failed" || latest.state === "interrupted" ? "text-destructive" : "text-foreground"}`}>{latest.state}</span></span>
          <Link to="/result/$id" params={{id: latest.id}} className="inline-flex items-center gap-1 font-medium text-brand underline underline-offset-4">{latest.final_available ? "Research result" : latest.partial_available ? "Open interim result" : "Run details"} <ArrowRight className="size-3.5" aria-hidden="true" /></Link>
          {latest.final_available && !board.findings.some(f => f.run_id === latest.id) && <button className="underline" onClick={() => {void recover()}}>Load saved result</button>}
        </div>
        {(latest.state === "failed" || latest.state === "interrupted") && <p role="alert" className="mt-2 text-sm text-muted-foreground">
          {latest.outcome === "timeout"
            ? latest.phase === "queued" ? "The browser engine did not finish starting in time. " : "The inquiry exceeded the browser time limit. "
            : "The inquiry did not finish. "}
          Last recorded: {latest.phase_label}, {latest.progress.requests} requests, {latest.progress.comparisons} comparisons. {latest.partial_available ? "Only an interim result is available." : "No interim result is available."}
        </p>}
      </div>}
    </section>
    {recent?.inquiry && <Disclosure label="Latest saved run details" className="rounded-2xl border bg-card p-2">
      <div className="px-2 pb-2">
      <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {([["Drafted", recent.inquiry.evaluated], ["Candidates", recent.inquiry.candidates], ["Deferred by limit", recent.inquiry.omitted_by_budget], ["Requests", `${recent.inquiry.requests}/${recent.inquiry.request_limit}`]] as const).map(([label, value]) => <div key={label} className="rounded-lg bg-secondary p-2.5"><dd className="font-mono text-lg font-medium tabular-nums">{value}</dd><dt className="text-xs text-muted-foreground">{label}</dt></div>)}
      </dl>
      <p className="mt-3 text-sm text-muted-foreground">Stop reason: {recent.inquiry.stop_reason.replaceAll("_", " ")}</p>
      <Disclosure className="mt-2 text-sm" label={`Deferred candidates (${recent.inquiry.deferred.length})`}><ul className="mt-1 list-disc pl-5">{recent.inquiry.deferred.map(i => <li key={i.id}>{i.subject ?? "Source question"}: {i.question}</li>)}</ul></Disclosure>
      <Disclosure className="mt-2 text-sm" label={`Deferred research tasks (${recent.inquiry.deferred_tasks.length})`}><ul className="mt-1 list-disc pl-5">{recent.inquiry.deferred_tasks.map((t, i) => <li key={`${t.subject}-${i}`}>{t.subject}: {t.reason}</li>)}</ul></Disclosure>
      </div>
    </Disclosure>}
    <section aria-labelledby="inquiry-board-title" className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="inquiry-board-title" className="text-xl font-semibold tracking-tight">Inquiry Board</h2>
        <span aria-live="polite" className="text-sm text-muted-foreground">{filtered.length} {filtered.length === 1 ? "inquiry" : "inquiries"}</span>
      </div>
      {board.entries.length > 0 && <Disclosure label={agent || filter !== "all" ? "Filter saved inquiries (active)" : "Filter saved inquiries"} className="rounded-xl border bg-card px-2">
        <div className="space-y-3 px-2 pb-3">
          <div>
            <label htmlFor="inquiry-agent" className="text-sm font-medium">Agent or platform name</label>
            <div className="mt-1 flex gap-2">
              <input id="inquiry-agent" type="search" value={agent} maxLength={100} aria-describedby="inquiry-agent-help"
                onChange={event => {setAgent(event.target.value); setShowAll(false)}} placeholder="e.g. Copilot"
                className="min-h-11 w-full min-w-0 rounded-lg border bg-background px-3 text-sm focus-visible:outline-2 focus-visible:outline-brand" />
              {agent && <button type="button" className="min-h-11 rounded-lg border px-3 text-sm" onClick={() => setAgent("")}>Clear</button>}
            </div>
            <p id="inquiry-agent-help" className="mt-1 text-xs text-muted-foreground">Matches words in saved inquiries only. It does not start a search or verify agent activity.</p>
          </div>
          <div role="group" aria-label="Filter by review status" className="flex flex-wrap gap-1.5">
            {(["all", ...reviewStatusSchema.options] as const).map(value => <button key={value} type="button" aria-pressed={filter === value} onClick={() => {setFilter(value); setShowAll(false)}} className={`min-h-9 rounded-full border px-3 text-xs font-medium capitalize ${filter === value ? "border-brand bg-brand text-brand-foreground" : "bg-card hover:bg-accent"}`}>{value} <span className="ml-0.5 font-mono">{value === "all" ? agentMatches.length : agentMatches.filter(e => inquiryStatus(e) === value).length}</span></button>)}
          </div>
        </div>
      </Disclosure>}
      {log.isError && <p role="alert">The local inquiry log could not be read.</p>}
      {!log.isError && !log.isPending && !filtered.length && !busy && <div className="rounded-2xl border border-dashed bg-card p-6 text-center">
        <Compass className="mx-auto size-7 text-brand" aria-hidden="true" />
        <h3 className="mt-3 font-semibold">{board.entries.length ? "No matching inquiries" : "No inquiries yet"}</h3>
        <p className="mx-auto mt-1 max-w-xs text-sm text-muted-foreground">{board.entries.length ? "Try a different name or review status." : "Choose a research window and start an inquiry. Questions and reviewed outcomes will appear here."}</p>
      </div>}
      {(showAll ? filtered : filtered.slice(0, 10)).map(entry => <InquiryCard key={entry.item.id} entry={entry} runs={current.filter(r => r.final_available && r.scope.mode !== "inquiry").map(r => ({id:r.id,label:`${r.scope.identifiers.join(", ") || r.scope.keywords.join(", ") || "Investigation"} · ${r.created_at.slice(0, 10)}`}))} refresh={log.refetch}/>)}
      {!showAll && filtered.length > 10 && <button className="rounded-full border px-4 py-2" onClick={() => setShowAll(true)}>Show all {filtered.length} inquiries</button>}
    </section>
    <ExportPage name="inquiry" disabled={log.isError || !board.findings.length} onExport={() => {void exportBoard()}}/>
  </div>;
}
