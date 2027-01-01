import { cveId } from "@/lib/sil.trace";
import { DISCOVERY_DAYS, type DiscoveryDays } from "@/lib/sil.format";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ArrowRight } from "lucide-react";
import { ReadAt } from "@/components/sil/ReadAt";
import { NuggetBody } from "@/components/sil/NuggetBody";
import type { Nugget } from "@/lib/sil.alert";
import { useStartSearch } from "@/components/sil/Leads";
import { exportChoices } from "@/components/sil/ExportMenu";
import { Outcome } from "@/components/sil/Outcome";
import { StartHere } from "@/components/sil/StartHere";
import { startPoints } from "@/lib/sil.start";
import { lastRun, splitByRun } from "@/lib/sil.overview";
import { untold } from "@/lib/sil.story";
import { Working } from "@/components/sil/Working";
import { RunProgress } from "@/components/sil/RunProgress";
import { WhatNow } from "@/components/sil/WhatNow";
import { plainQuestion, topQuestions } from "@/lib/sil.plain";
import { deferredTasks, sameKind } from "@/lib/sil.groups";
import { CarriedView } from "@/components/sil/CarriedView";
import { NewsView } from "@/components/sil/NewsView";
import { TakeCard } from "@/components/sil/TakeCard";
import { questionCard } from "@/lib/sil.cards";
import { StoryView } from "@/components/sil/StoryView";
import { PublicationsView } from "@/components/sil/PublicationsView";
import { GoldView } from "@/components/sil/GoldView";
import { HighAlert } from "@/components/sil/HighAlert";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { CredentialCheck } from "@/components/sil/CredentialCheck";
import { Disclosure } from "@/components/sil/Disclosure";
import { toast } from "sonner";
import { ExportPage } from "@/components/sil/AuditDetails";
import { cancelRun, forgetQuestions, getRunResult, listRuns, startRun, waitingQuestions } from "@/lib/sil.engine";
import { emptyInquiryLog, inquiryStatus, matchesInquiryAgent, readInquiryLog, reviewChoices, reviewInquiry, rememberInquiryFinding, reviewStatusSchema, type InquiryEntry, type InquiryStatus } from "@/lib/sil.inquiry";
import { endedText, isActive, PROBLEM } from "@/lib/sil.labels";
import { historyExport, verifyAuditDigest } from "@/lib/sil.report";
import type { Finding } from "@/lib/sil.schema";
import { deliverFile } from "@/lib/sil.actions";
import { useReady } from "@/lib/sil.ready";

export const Route = createFileRoute("/inquiry")({ head: () => ({meta: [{title: "Discovery | SIL Explorer"}]}), component: InquiryBoard });
const statusTone: Record<InquiryStatus, string> = {
  open: "border-brand/25 bg-brand-soft text-brand",
  unconfirmed: "border-input bg-secondary text-foreground",
  confirmed: "border-brand/25 bg-brand-soft text-brand",
  refuted: "border-destructive/25 bg-card text-destructive",
  deferred: "border-input bg-secondary text-muted-foreground",
  answered: "border-input bg-card text-foreground",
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

function InquiryCard({ entry, runs, evidence, found, waits, blocked, look, refresh }: { blocked: boolean; look: (subject: string, gap?: string) => void; entry: InquiryEntry; waits: string | undefined; found: Nugget | undefined; evidence: Finding["evidence"]; runs: {id: string; label: string}[]; refresh: () => Promise<unknown> }) {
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
  const plain = plainQuestion(q.open_question, q.subject);
  return <article className="min-w-0 overflow-clip rounded-lg border border-input/70 bg-card">
    <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-secondary px-4 py-2.5">
      <h3 className="min-w-0 break-words font-mono text-sm font-medium text-brand">{q.subject ?? "Source or method question"}</h3>
      <span className={`rounded-lg border px-2.5 py-1 text-xs font-medium capitalize ${statusTone[review]}`}>{review}</span>
    </div>
    <div className="space-y-4 p-4">
    <p className="break-words text-base font-medium leading-snug">{plain}</p>
    {q.answer && <p className="text-[15px] leading-relaxed break-words"><span className="font-semibold">Answer: </span>{q.answer}</p>}
    {found && <NuggetBody nugget={found} />}
    {nugget && <dl className="grid gap-2 text-sm leading-relaxed break-words sm:grid-cols-3">{nugget.map(([label, text]) => <div key={label} className="tile"><dt className="font-medium">{label}</dt><dd className="mt-1 text-muted-foreground">{text}</dd></div>)}</dl>}
    <div className="flex flex-wrap gap-2 text-sm font-medium text-brand">{q.subject && !agentPage && <button type="button" disabled={blocked} onClick={() => {if (q.subject) look(q.subject, waits)}} className="press inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-lg action px-4 disabled:opacity-60">Look into this <ArrowRight className="size-3.5" aria-hidden="true" /></button>}
      {agentPage && q.subject && <Link to="/agent-trace" search={{source: q.subject}} className="inline-flex min-h-11 items-center gap-1 rounded-lg border border-brand/30 px-3 hover:bg-brand-soft">Follow in Agent Trace <ArrowRight className="size-3.5" aria-hidden="true" /></Link>}
      {q.subject && cveId(q.subject) && <Link to="/agent-trace" search={{cve: q.subject}} className="inline-flex min-h-11 items-center gap-1 rounded-lg border border-brand/30 px-3 hover:bg-brand-soft">Projects that name it <ArrowRight className="size-3.5" aria-hidden="true" /></Link>}
      {versions.map((e, i) => <a key={e.ref} href={pageUrl(e.source_url)} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center gap-1 rounded-lg border px-3 hover:bg-secondary">{i === 0 ? "Page before" : "Page after"}, {e.version_at?.slice(0, 10)}<span className="sr-only"> (opens in a new window)</span></a>)}</div>
    <Disclosure label="Why this question, and its evidence" className="text-sm text-muted-foreground">
      <dl className="space-y-3 py-2 leading-relaxed break-words">
        {plain !== q.open_question && <div><dt className="font-medium text-foreground">Exact question</dt><dd className="mt-0.5">{q.open_question}</dd></div>}
        {!nugget && <div><dt className="font-medium text-foreground">Hypothesis</dt><dd className="mt-0.5">{q.hypothesis}</dd></div>}
        <div><dt className="font-medium text-foreground">Next verification step</dt><dd className="mt-0.5">{q.next_step}</dd></div>
      </dl>
      <p className="mb-3"><Link to="/result/$id" params={{id: entry.run_id}} className="font-medium text-brand underline underline-offset-4">Open the run result</Link></p>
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
    {!isNugget(q.origin) && entry.history[0] && <TakeCard card={() => questionCard(q, evidence, entry.history[0]?.at ?? "")} name={plain} className="justify-end border-t pt-1" />}
    <Disclosure label="Settle it yourself" className="text-sm">
      <div className="mt-2 grid gap-2"><label>Status <select className="ml-2 rounded border bg-background p-1" value={status} onChange={event => {const parsed = reviewStatusSchema.safeParse(event.target.value); if (parsed.success) setStatus(parsed.data)}}>{reviewChoices.map(s => <option key={s}>{s}</option>)}</select></label>
      <label>Verification result <select className="mt-1 block w-full rounded border bg-background p-2" value={evidenceId} onChange={e => setEvidenceId(e.target.value)}><option value="">No separate result selected</option>{runs.filter(r => r.id !== entry.run_id).map(r => <option key={r.id} value={r.id}>{r.label}</option>)}</select></label>
      <label>Review note<textarea className="mt-1 block w-full rounded border bg-background p-2" value={note} maxLength={2000} onChange={e => setNote(e.target.value)} /></label>
      <p className="text-xs text-muted-foreground">Confirmed and refuted are reviewer decisions, requiring a separate verified investigation of the same subject. They do not automatically establish a SIL loss.</p>
      <button className="w-fit rounded-lg action px-4 py-2 font-medium disabled:opacity-50" disabled={saving || !note.trim()} onClick={() => {void saveReview()}}>Save review</button></div>
    </Disclosure>
    </div>
  </article>;
}

function InquiryBoard() {
  const client = useQueryClient();
  const ready = useReady();
  const navigate = useNavigate();
  const search = useStartSearch();
  const [days, setDays] = useState<DiscoveryDays>(3);
  const [starting, setStarting] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const [wholeBoard, setWholeBoard] = useState(false);
  const [earlierOpen, setEarlierOpen] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [filter, setFilter] = useState<InquiryStatus | "all">("all");
  const [agent, setAgent] = useState("");
  const runs = useQuery({queryKey: ["runs"], queryFn: listRuns, refetchInterval: 2000});
  // A result from a file is no check of this device: it neither stands for the last run nor settles a question.
  const current = runs.data?.ok ? runs.data.data.runs.filter(r => !r.imported) : [];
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
  // What the last run asked stands on the page; older questions stay, folded below it.
  const { latest: asked, earlier } = splitByRun(filtered, board);
  const nuggets = asked.filter(e => isNugget(e.item.origin));
  const aboutAgents = asked.filter(e => isAgent(e.item.origin));
  const questions = asked.filter(e => !isNugget(e.item.origin) && !isAgent(e.item.origin));
  const kinds = sameKind(questions, e => e.item);
  const settled = new Set(board.entries.filter(e => inquiryStatus(e) !== "open").map(e => e.item.id));
  const recent = lastRun(board);
  // A high alert shows as soon as the interim result holds it, not only when the run is done.
  const running = busy?.scope.mode === "inquiry" && busy.partial_available ? busy : undefined;
  const interim = useQuery({queryKey: ["run", running?.id, "alert", running?.progress.requests], enabled: Boolean(running),
    queryFn: () => getRunResult({data: {id: running?.id ?? ""}}), placeholderData: previous => previous});
  const alerting = running ? (interim.data?.ok ? interim.data.data.finding : null) : recent;
  // Three or more of the same kind fold under one heading; the first one shows what they are about.
  const group = (same: InquiryEntry[]) => same.length < 3 ? same.map(card) :
    <Disclosure key={same[0]?.item.id ?? ""} label={<span><span className="font-semibold">{same.length} similar {same[0]?.item.origin === "nugget_email" ? "questions about e-mail addresses" : "questions"}</span><span className="mt-0.5 block font-normal text-muted-foreground">{same[0] && plainQuestion(same[0].item.open_question, same[0].item.subject)}</span></span>} className="text-sm">
      <div className="space-y-4">{same.map(card)}</div>
    </Disclosure>;
  const first = topQuestions(recent?.inquiry?.inquiries ?? [], settled).flatMap(q => board.entries.find(e => e.item.id === q.id) ?? []);
  const goldFound = (recent?.gold ?? []).length > 0;
  const card = (entry: InquiryEntry) => <InquiryCard key={entry.item.id} entry={entry} waits={waiting.data?.questions.find(q => q.question === entry.item.open_question)?.gap} evidence={board.findings.find(f => f.run_id === entry.run_id)?.evidence ?? []} found={board.findings.find(f => f.run_id === entry.run_id)?.nuggets?.find(n => n.question === entry.item.open_question)} runs={current.filter(r => r.final_available && (r.scope.mode !== "inquiry" || entry.item.origin.startsWith("agent_"))).map(r => ({id:r.id,label:`${r.scope.identifiers.join(", ") || r.scope.keywords.join(", ") || (r.scope.mode === "inquiry" ? "Agent Discovery" : "Signal Trace")} · ${r.created_at.slice(0, 10)}`}))} blocked={Boolean(busy)} look={search.trace} refresh={log.refetch}/>;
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
      await deliverFile(new Blob([JSON.stringify(await historyExport(board), null, 2)], {type: "application/json;charset=utf-8"}), "sil-explorer-discovery-all-runs.json");}
    catch {toast.error("Export refused: verification failed or export unavailable");}
  }
  const discovering = busy?.scope.mode === "inquiry" ? busy : undefined;
  if (search.busy !== null) return <Working title="Getting ready" now={`Starting the check of ${search.busy}.`} />;
  if (starting || discovering) return <div>
    {discovering ? <div className="pt-4"><RunProgress run={discovering} stopping={stopping} onStop={() => {setStopping(true); void cancelRun({data: {id: discovering.id}}).then(() => client.invalidateQueries({queryKey: ["runs"]})).catch(() => toast.error("Cancellation failed")).finally(() => setStopping(false))}} /></div>
      : <Working title="Getting ready" now="Starting the discovery. The first time takes a little longer, because the research engine loads in your browser." />}
    {alerting && running && <HighAlert finding={alerting} className="mt-4" />}
    <p className="mt-4 text-sm leading-relaxed text-muted-foreground">Your result appears here when the discovery is done.{recent && <> Until then you can read <Link to="/result/$id" params={{id: recent.run_id}} className="font-medium text-foreground underline underline-offset-4">the previous one</Link>.</>}</p>
  </div>;
  return <div>
    <PageHero title="Discovery">
      {!recent && <p>Pick a period. You see what changed in that time, and what is still unclear.</p>}
    </PageHero>
    {search.problem && <p role="alert" className="mb-4 rounded-lg border border-brand/40 bg-card p-4 text-[15px] leading-relaxed">{search.problem}</p>}
    <div className="page-panels">
    <Panel id="start-title" title={recent ? "Start a new discovery" : "Start a discovery"}>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <fieldset className="w-full min-w-0 sm:w-auto">
          <legend className="mb-2 text-xs font-medium text-muted-foreground">Time period</legend>
          <div className="grid grid-cols-4 divide-x divide-input overflow-hidden rounded-lg border border-input bg-card">
            {DISCOVERY_DAYS.map(n => <button key={n} type="button" aria-pressed={days === n} disabled={starting || Boolean(busy)} onClick={() => setDays(n)} className={`min-h-12 px-1 text-sm font-medium transition-colors sm:px-4 disabled:opacity-65 ${days === n ? "chosen" : "hover:bg-accent"}`}>{n < 7 ? `${n * 24} hours` : `${n} days`}</button>)}
          </div>
          {days === 0.5 && <p className="mt-2 max-w-md text-xs leading-relaxed text-muted-foreground">Shows what is new. Whether NVD lags behind can only be judged after 72 hours. CISA gives a day without a time, so its list is read per day.</p>}
        </fieldset>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <button type="button" disabled={starting || !ready || Boolean(busy)} className="inline-flex min-h-12 flex-1 items-center justify-center gap-2 rounded-lg action px-5 py-3 text-sm font-semibold disabled:opacity-65 sm:flex-none" onClick={() => {void start()}}>
            Start discovery <ArrowRight size={16} aria-hidden="true" />
          </button>
        </div>
      </div>
      {waiting.data && !busy && <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
        {waiting.data.questions.length === 1 ? "1 open question" : `${waiting.data.questions.length} open questions`} from {waiting.data.since.slice(0, 10)} {waiting.data.questions.length === 1 ? "goes" : "go"} along with the next run.{" "}
        <button type="button" className="font-medium text-brand underline underline-offset-4" onClick={() => {void forgetQuestions().then(() => waiting.refetch()).catch(() => toast.error("The questions could not be removed"))}}>Start without them</button>
      </p>}
      {busy && busy.scope.mode !== "inquiry" && <p role="status" className="mt-4 text-sm">Another check is running. <Link to="/result/$id" params={{id: busy.id}} className="font-medium underline">Open it</Link></p>}
      {latest && !busy && latest.id !== recent?.run_id && <div className="mt-4 border-t pt-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground">Latest run: <span className={`font-medium capitalize ${latest.state === "failed" || latest.state === "interrupted" ? "text-destructive" : "text-foreground"}`}>{latest.state}</span></span>
          <Link to="/result/$id" params={{id: latest.id}} className="inline-flex items-center gap-1 font-medium text-brand underline underline-offset-4">{latest.final_available ? "Research result" : latest.partial_available ? "Open interim result" : "Run details"} <ArrowRight className="size-3.5" aria-hidden="true" /></Link>
          {latest.final_available && !board.findings.some(f => f.run_id === latest.id) && <button className="underline" onClick={() => {void recover()}}>Load saved result</button>}
        </div>
        {(latest.state === "failed" || latest.state === "interrupted") && <p role="alert" className="mt-2 text-sm text-muted-foreground">
          {latest.outcome === "timeout"
            ? latest.phase === "queued" ? "The browser engine did not finish starting in time. " : "The run exceeded the browser time limit. "
            : latest.state === "interrupted" || latest.phase === "queued" ? `${endedText(latest).text} ` : "The run did not finish. "}
          When the run stopped: {latest.phase_label}, {latest.progress.requests} requests, {latest.progress.comparisons} comparisons. {latest.partial_available ? "Only an interim result is available." : "No interim result is available."}
        </p>}
      </div>}
    </Panel>
    {recent && <NewsView finding={recent} />}
    {alerting && <HighAlert finding={alerting} />}
    {recent && <>{recent.final && <ReadAt at={recent.observed_at} className="mb-4" />}<Outcome finding={recent} id={recent.run_id} /><StoryView at={recent.final ? recent.observed_at : null} finding={{ fixes: recent.fixes, stories: untold(recent) }} /><StartHere points={startPoints(recent)} cve={null} show={() => void navigate({to: "/result/$id", params: {id: recent.run_id}})} /></>}
    {recent && goldFound && <GoldView finding={recent} research />}
    {first.length > 0 && <Panel id="first-title" title={first.length === 1 ? "One question to start with" : `${first.length === 2 ? "Two" : "Three"} questions to start with`}>
      <p className="mb-3 text-sm leading-relaxed text-muted-foreground">One tap starts the check.</p>
      <div className="space-y-4">{first.map(card)}</div>
    </Panel>}
    {recent && <WhatNow choices={exportChoices(recent, recent.run_id)} note="This result is saved on this device." />}
    {recent && <h2 className="mt-8 text-base font-semibold">More from this run</h2>}
    {recent && !goldFound && <Disclosure label="Facts followed over the chain" className="panel"><div><GoldView finding={recent} research /></div></Disclosure>}
    {recent?.inquiry && <Disclosure label="Latest saved run details" className="panel">
      <div>
      <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {([["Drafted", recent.inquiry.evaluated], ["Candidates", recent.inquiry.candidates], ["Deferred by limit", recent.inquiry.omitted_by_budget], ["Requests", `${recent.inquiry.requests}/${recent.inquiry.request_limit}`]] as const).map(([label, value]) => <div key={label} className="rounded-lg bg-secondary p-2.5"><dd className="font-mono text-lg font-medium tabular-nums">{value}</dd><dt className="text-xs text-muted-foreground">{label}</dt></div>)}
      </dl>
      <p className="mt-3 text-sm text-muted-foreground">Stop reason: {recent.inquiry.stop_reason.replaceAll("_", " ")}</p>
      {(recent.inquiry.set_aside ?? []).length > 0 && <div className="mt-3 text-sm"><h3 className="font-semibold">No question of its own</h3><ul className="mt-1 list-disc pl-5">{(recent.inquiry.set_aside ?? []).map((x) => <li key={x.reason}>{x.count} × {x.reason}.</li>)}</ul></div>}
      <Disclosure className="text-sm" label={`Deferred candidates (${recent.inquiry.deferred.length})`}><ul className="mt-1 list-disc pl-5">{recent.inquiry.deferred.map(i => <li key={i.id}>{i.subject ?? "Source question"}: {i.question}</li>)}</ul></Disclosure>
      <Disclosure className="text-sm" label={`Deferred research tasks (${deferredTasks(recent.inquiry.deferred_tasks).length})`}><ul className="mt-1 list-disc pl-5">{deferredTasks(recent.inquiry.deferred_tasks).map((line) => <li key={line}>{line}</li>)}</ul></Disclosure>
      </div>
    </Disclosure>}
    {recent?.publications && <PublicationsView finding={recent} />}
    {recent?.carried && <Disclosure label={`Asked again from last time (${recent.carried.asked.length})`} className="panel"><div><CarriedView finding={recent} /></div></Disclosure>}
    {first.length > 0 && !wholeBoard ? <button type="button" className="min-h-12 w-full rounded-lg border border-input bg-card px-4 text-left text-sm font-medium hover:bg-accent" onClick={() => setWholeBoard(true)}>Show all {questions.length} {questions.length === 1 ? "question" : "questions"} from the last run</button> : (board.entries.length > 0 || log.isError) &&
    <Panel id="inquiry-board-title" title="Questions from the last run" aside={<span aria-live="polite">{questions.length} {questions.length === 1 ? "question" : "questions"}</span>}>
      <div className="space-y-4">
      {board.entries.length > 0 && <Disclosure label={agent || filter !== "all" ? "Filter questions (active)" : "Filter questions"} className="text-sm">
        <div className="space-y-3">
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
            {(["all", ...reviewStatusSchema.options] as const).map(value => <button key={value} type="button" aria-pressed={filter === value} onClick={() => {setFilter(value); setShowAll(false)}} className={`min-h-9 rounded-lg border px-3 text-xs font-medium capitalize ${filter === value ? "chosen" : "bg-card hover:bg-accent"}`}>{value} <span className="ml-0.5 font-mono">{value === "all" ? agentMatches.length : agentMatches.filter(e => inquiryStatus(e) === value).length}</span></button>)}
          </div>
        </div>
      </Disclosure>}
      {log.isError && <p role="alert">The saved questions on this device could not be read.</p>}
      {!log.isError && !log.isPending && !questions.length && !busy && <div className="tile text-center !p-6">
        <h3 className="font-semibold">{board.entries.length ? "No matching questions" : "No questions yet"}</h3>
        <p className="mx-auto mt-1 max-w-xs text-sm text-muted-foreground">{board.entries.length ? "Try a different name or review status." : "Choose a research window and start. Questions and reviewed outcomes appear here."}</p>
      </div>}
      {(showAll ? kinds : kinds.slice(0, 10)).map(group)}
      {!showAll && kinds.length > 10 && <button className="min-h-11 rounded-lg border px-4 py-2" onClick={() => setShowAll(true)}>Show all {questions.length} questions</button>}
      </div>
    </Panel>}
    {aboutAgents.length > 0 && <Disclosure label={`Changed pages about AI products (${aboutAgents.length})`} className="panel">
      <div>
        <p className="mt-2 mb-4 text-sm leading-relaxed text-muted-foreground">New or changed sentences on the public pages of AI makers, such as a changelog. Ordinary news of the maker, not a gap between security records.</p>
        <div className="space-y-4">{sameKind(aboutAgents, e => e.item).map(group)}</div>
      </div>
    </Disclosure>}
    {nuggets.length > 0 && <Disclosure label={`Raw text finds (${nuggets.length})`} className="panel">
      <div>
        <p className="mt-2 mb-4 text-sm leading-relaxed text-muted-foreground">Text that nobody asked for, such as a command, a key or an e-mail address. A reason to look, not proof of an attack or a leak.</p>
        <div className="space-y-4">{sameKind(nuggets, e => e.item).map(group)}</div>
      </div>
    </Disclosure>}
    {earlier.length > 0 && <Disclosure label={`From earlier runs (${earlier.length})`} className="panel" onToggle={event => setEarlierOpen(event.currentTarget.open)}>
      <div>
        <p className="mt-2 mb-4 text-sm leading-relaxed text-muted-foreground">The last run did not ask these again. They stay here with your notes until you settle them.</p>
        {earlierOpen && <div className="space-y-4">{sameKind(earlier, e => e.item).map(group)}</div>}
      </div>
    </Disclosure>}
    <CredentialCheck />
    {board.findings.length > 0 && <ExportPage name="inquiry" label={`Export all runs and questions (${board.findings.length} ${board.findings.length === 1 ? "run" : "runs"}, raw JSON)`}
      hint="Everything Discovery keeps on this device: every run, every question and your own notes. For one result only, choose “Keep the evidence” above." disabled={log.isError} onExport={() => {void exportBoard()}}/>}
    </div>
  </div>;
}
