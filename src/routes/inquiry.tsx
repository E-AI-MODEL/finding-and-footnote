import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { ExportPage } from "@/components/sil/AuditDetails";
import { cancelRun, getRunResult, listRuns, startRun } from "@/lib/sil.engine";
import { emptyInquiryLog, inquiryStatus, readInquiryLog, reviewInquiry, rememberInquiryFinding, reviewStatusSchema, type InquiryEntry, type InquiryStatus } from "@/lib/sil.inquiry";
import { isActive, PROBLEM } from "@/lib/sil.labels";
import { verifyAuditDigest } from "@/lib/sil.report";
import { deliverFile } from "@/lib/sil.actions";

export const Route = createFileRoute("/inquiry")({ head: () => ({meta: [{title: "Inquiry | SIL Explorer"}]}), component: InquiryBoard });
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
  return <article className="space-y-3 rounded-2xl border p-4">
    <div className="flex flex-wrap gap-2 text-xs"><span className="rounded-full border px-2 py-1 font-medium capitalize">{inquiryStatus(entry)}</span>
      <span className="rounded-full border px-2 py-1">{q.origin.replaceAll("_", " ")}</span>
      {q.loss_form && <span className="rounded-full border px-2 py-1">{labels[q.loss_form]} candidate</span>}
      {q.related_phenomenon && <span className="rounded-full border px-2 py-1">{labels[q.related_phenomenon]}</span>}
    </div>
    <h3 className="font-semibold">{q.subject ?? "Source or method question"}</h3>
    <p className="text-sm font-medium">{q.open_question}</p>
    <dl className="grid gap-1 text-sm"><dt className="font-medium">Hypothesis</dt><dd>{q.hypothesis}</dd><dt className="mt-2 font-medium">Next verification step</dt><dd>{q.next_step}</dd>
      <dt className="mt-2 font-medium">Evidence status now</dt><dd>{q.evidence_status_now.replaceAll("_", " ")}</dd>
      <dt className="mt-2 font-medium">Expected evidence</dt><dd>{q.expected_evidence.replaceAll("_", " ")}</dd>
      <dt className="mt-2 font-medium">Chain functions</dt><dd>{q.chain_positions.join(", ") || "Not established"}</dd>
      <dt className="mt-2 font-medium">Loss established by inquiry</dt><dd>No</dd></dl>
    <div className="flex flex-wrap gap-3 text-sm underline underline-offset-4">{q.subject && <Link to="/" search={{q: q.subject}}>Investigate subject</Link>}
      <Link to="/result/$id" params={{id: entry.run_id}}>Open verified research result</Link></div>
    <details className="text-sm"><summary className="cursor-pointer font-medium">Engine provenance and review history</summary>
      <p className="mt-2 break-all">Origin: {q.origin_id}</p><p>{q.basis_ids.length} journal basis IDs · {q.seed_ids.length} native seed candidates · {q.evidence_refs.length} exported evidence references</p>
      <ul className="mt-2 list-disc pl-5">{entry.history.map((event, index) => <li key={`${event.at}-${index}`}>{event.status} · {event.at.slice(0, 10)} · {event.note}{event.evidence_run && ` · Evidence run ${event.evidence_run}`}</li>)}</ul>
    </details>
    <details className="border-t pt-2 text-sm"><summary className="cursor-pointer font-medium">Record review outcome</summary>
      <div className="mt-2 grid gap-2"><label>Status <select className="ml-2 rounded border bg-background p-1" value={status} onChange={event => {const parsed = reviewStatusSchema.safeParse(event.target.value); if (parsed.success) setStatus(parsed.data)}}>{reviewStatusSchema.options.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Verification result <select className="mt-1 block w-full rounded border bg-background p-2" value={evidenceId} onChange={e => setEvidenceId(e.target.value)}><option value="">No separate result selected</option>{runs.filter(r => r.id !== entry.run_id).map(r => <option key={r.id} value={r.id}>{r.label}</option>)}</select></label>
      <label>Review note<textarea className="mt-1 block w-full rounded border bg-background p-2" value={note} maxLength={2000} onChange={e => setNote(e.target.value)} /></label>
      <p className="text-xs text-muted-foreground">Confirmed and refuted are reviewer decisions, requiring a separate verified investigation of the same subject. They do not automatically establish a SIL loss.</p>
      <button className="w-fit rounded-full border px-4 py-2 disabled:opacity-50" disabled={saving || !note.trim()} onClick={() => {void saveReview()}}>Save review</button></div>
    </details>
  </article>;
}

function InquiryBoard() {
  const client = useQueryClient();
  const [days, setDays] = useState<3 | 7 | 30>(3);
  const [starting, setStarting] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [filter, setFilter] = useState<InquiryStatus | "all">("all");
  const log = useQuery({queryKey: ["inquiry-log"], queryFn: readInquiryLog, refetchInterval: 3000});
  const runs = useQuery({queryKey: ["runs"], queryFn: listRuns, refetchInterval: 2000});
  const current = runs.data?.ok ? runs.data.data.runs : [];
  const busy = current.find(isActive);
  const latest = current.find(r => r.scope.mode === "inquiry");
  const board = log.data ?? emptyInquiryLog;
  const filtered = board.entries.filter(e => filter === "all" || inquiryStatus(e) === filter);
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
  return <div className="mx-auto max-w-3xl space-y-5 pt-9">
    <nav className="flex gap-2 text-sm"><Link to="/" className="rounded-full border px-4 py-2">Investigate</Link><span className="rounded-full bg-primary px-4 py-2 text-primary-foreground">Inquiry</span></nav>
    <h1 className="text-3xl font-semibold">Inquiry</h1><p className="text-muted-foreground">Open research questions from the NGBSE gap engine, seed planner and Blindspot review. An inquiry is not a finding.</p>
    <div className="flex flex-wrap items-center gap-2"><label>Research window <select value={days} className="rounded border bg-background p-2" onChange={e => {const n = Number(e.target.value); if (n === 3 || n === 7 || n === 30) setDays(n)}}><option value={3}>72 hours</option><option value={7}>7 days</option><option value={30}>30 days</option></select></label>
      <button disabled={starting || Boolean(busy)} className="rounded-full bg-primary px-4 py-2 text-primary-foreground disabled:opacity-50" onClick={() => {void start()}}>Start Inquiry</button>
      {busy?.scope.mode === "inquiry" && <button className="rounded-full border px-4 py-2" onClick={() => {void cancelRun({data: {id: busy.id}}).then(() => client.invalidateQueries({queryKey: ["runs"]})).catch(() => toast.error("Cancellation failed"))}}>Cancel</button>}</div>
    {busy && <p role="status" className="text-sm">{busy.scope.mode === "inquiry" ? `Inquiry in progress · ${busy.phase_label} · ${busy.progress.requests}/180 requests · round ${busy.progress.round}` : "An investigation is in progress."}</p>}
    {latest && !busy && <div className="text-sm">Latest run: {latest.state} · <Link to="/result/$id" params={{id: latest.id}} className="underline">Research result</Link>{latest.final_available && !board.findings.some(f => f.run_id === latest.id) && <button className="ml-3 underline" onClick={() => {void recover()}}>Load saved result</button>}</div>}
    {recent?.inquiry && <section className="rounded-xl border p-3 text-sm"><p>{recent.inquiry.evaluated} drafted · {recent.inquiry.candidates} candidates · {recent.inquiry.omitted_by_budget} deferred by candidate limit</p><p>{recent.inquiry.requests}/{recent.inquiry.request_limit} requests · {recent.inquiry.stop_reason.replaceAll("_", " ")}</p><details className="mt-2"><summary className="cursor-pointer">Deferred candidates</summary><ul className="list-disc pl-5">{recent.inquiry.deferred.map(i => <li key={i.id}>{i.subject ?? "Source question"}: {i.question}</li>)}</ul></details><details><summary className="cursor-pointer">Deferred research tasks ({recent.inquiry.deferred_tasks.length})</summary><ul className="list-disc pl-5">{recent.inquiry.deferred_tasks.map((t, i) => <li key={`${t.subject}-${i}`}>{t.subject}: {t.reason}</li>)}</ul></details></section>}
    <div className="flex flex-wrap items-center gap-2 text-sm"><label>Review status <select className="rounded border bg-background p-1" value={filter} onChange={e => {const v=e.target.value;const parsed=reviewStatusSchema.safeParse(v);if(v==="all")setFilter(v);else if(parsed.success)setFilter(parsed.data)}}><option value="all">All</option>{reviewStatusSchema.options.map(s => <option key={s}>{s}</option>)}</select></label><span>{filtered.length} inquiries</span></div>
    {log.isError && <p role="alert">The local inquiry log could not be read.</p>}
    {!filtered.length && !busy && <p className="text-sm text-muted-foreground">No inquiries in this view.</p>}
    {(showAll ? filtered : filtered.slice(0, 10)).map(entry => <InquiryCard key={entry.item.id} entry={entry} runs={current.filter(r => r.final_available && r.scope.mode !== "inquiry").map(r => ({id:r.id,label:`${r.scope.identifiers.join(", ") || r.scope.keywords.join(", ") || "Investigation"} · ${r.created_at.slice(0, 10)}`}))} refresh={log.refetch}/>)}
    {!showAll && filtered.length > 10 && <button className="rounded-full border px-4 py-2" onClick={() => setShowAll(true)}>Show all {filtered.length} inquiries</button>}
    <ExportPage name="inquiry" disabled={log.isError || !board.findings.length} onExport={() => {void exportBoard()}}/>
  </div>;
}
