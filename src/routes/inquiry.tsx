import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, FileDown, ListChecks } from "lucide-react";
import { useState, type ReactNode } from "react";
import { toast } from "sonner";
import { z } from "zod";

import { ActionBar } from "@/components/sil/ActionBar";
import type { Act } from "@/components/sil/ActionMenu";
import { CredentialCheck } from "@/components/sil/CredentialCheck";
import { HighAlert } from "@/components/sil/HighAlert";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { QuestionBoard } from "@/components/sil/QuestionBoard";
import { ResultLayers } from "@/components/sil/ResultLayers";
import { RunProgress } from "@/components/sil/RunProgress";
import { Working } from "@/components/sil/Working";
import { deliverFile } from "@/lib/sil.actions";
import { cancelRun, forgetQuestions, getRunResult, listRuns, startRun, waitingQuestions } from "@/lib/sil.engine";
import { PeriodDial } from "@/components/sil/ResearchDial";
import { DISCOVERY_DAYS, type DiscoveryDays } from "@/lib/sil.format";
import { emptyInquiryLog, readInquiryLog, rememberInquiryFinding } from "@/lib/sil.inquiry";
import { endedText, isActive, PROBLEM } from "@/lib/sil.labels";
import { lastRun } from "@/lib/sil.overview";
import { useReady } from "@/lib/sil.ready";
import { historyExport, verifyAuditDigest } from "@/lib/sil.report";
import type { RunStatus } from "@/lib/sil.schema";
import { linkText } from "@/lib/sil.search";

export const Route = createFileRoute("/inquiry")({
  validateSearch: z.object({ item: linkText, view: linkText, ref: linkText, proof: z.boolean().optional().catch(undefined) }),
  head: () => ({ meta: [{ title: "Discovery | SIL Explorer" }, { name: "description", content: "See what changed across security sources, and what is still unclear." }] }),
  component: Discovery,
});

/** What became of a run that left no result to read. */
function Unfinished({ run, recover }: { run: RunStatus; recover: (() => void) | null }) {
  const failed = run.state === "failed" || run.state === "interrupted";
  return (
    <div className="panel panel-working text-sm" role={failed ? "alert" : undefined}>
      <p className="leading-relaxed"><span className="font-semibold">Your last discovery: {endedText(run).title.toLowerCase()}. </span>{endedText(run).text}</p>
      <p className="flex flex-wrap gap-x-5">
        {(run.final_available || run.partial_available) && <Link to="/result/$id" params={{ id: run.id }} className="inline-flex min-h-11 items-center font-medium underline underline-offset-4">{run.final_available ? "Open the result" : "Open what was found until then"}</Link>}
        {recover && <button type="button" className="min-h-11 cursor-pointer font-medium underline underline-offset-4" onClick={recover}>Load saved result</button>}
      </p>
    </div>
  );
}

function Start({ busy, onStart, children }: { busy: RunStatus | undefined; onStart: (days: DiscoveryDays) => void; children?: ReactNode }) {
  const ready = useReady();
  const [days, setDays] = useState<DiscoveryDays>(3);
  const waiting = useQuery({ queryKey: ["waiting-questions"], queryFn: waitingQuestions });
  const n = waiting.data?.questions.length ?? 0;
  return (
    <div>
      <PageHero title="Discovery"><p>Pick a period. You see what changed in that time, and what is still unclear.</p></PageHero>
      <div className="page-panels">
        <Panel id="start-title" title="Start a discovery">
          <fieldset className="min-w-0">
            <legend className="mb-2 text-xs font-medium text-muted-foreground">Time period</legend>
            <div className="grid grid-cols-4 divide-x divide-input overflow-hidden rounded-lg border border-input bg-card">
              {DISCOVERY_DAYS.map((d) => <button key={d} type="button" aria-pressed={days === d} disabled={Boolean(busy)} onClick={() => setDays(d)} className={`min-h-12 px-1 text-sm font-medium transition-colors disabled:opacity-65 ${days === d ? "chosen" : "hover:bg-accent"}`}>{d < 7 ? `${d * 24} hours` : `${d} days`}</button>)}
            </div>
            <PeriodDial hours={days*24} disabled={Boolean(busy)} choose={h=>setDays(h/24)} />
            {days <= 1 && <p className="mt-2 max-w-md text-xs leading-relaxed text-muted-foreground">Shows what is new. Whether NVD lags behind can only be judged after 72 hours. CISA gives a day without a time, so its list is read per day.</p>}
          </fieldset>
          <button type="button" disabled={!ready || Boolean(busy)} className="press mt-3 inline-flex min-h-12 w-full cursor-pointer items-center justify-center gap-2 rounded-lg action px-5 text-[15px] font-semibold disabled:opacity-65 sm:w-auto" onClick={() => onStart(days)}>Start discovery <ArrowRight size={16} aria-hidden="true" /></button>
          {n > 0 && !busy && waiting.data && <p className="mt-4 text-sm leading-relaxed text-muted-foreground">{n === 1 ? "1 open question" : `${n} open questions`} from {waiting.data.since.slice(0, 10)} {n === 1 ? "goes" : "go"} along with the next run.{" "}
            <button type="button" className="font-medium text-brand underline underline-offset-4" onClick={() => { void forgetQuestions().then(() => waiting.refetch()).catch(() => toast.error("The questions could not be removed")); }}>Start without them</button></p>}
          {busy && <p role="status" className="mt-4 text-sm">Another check is running. <Link to="/result/$id" params={{ id: busy.id }} className="font-medium underline">Open it</Link></p>}
        </Panel>
        {children}
        <CredentialCheck />
      </div>
    </div>
  );
}

function Discovery() {
  const client = useQueryClient();
  const navigate = Route.useNavigate();
  const search = Route.useSearch();
  const [starting, setStarting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const runs = useQuery({ queryKey: ["runs"], queryFn: listRuns, refetchInterval: 2000 });
  // A result from a file is no check of this device: it neither stands for the last run nor settles a question.
  const current = runs.data?.ok ? runs.data.data.runs.filter((r) => !r.imported) : [];
  const busy = current.find(isActive);
  const latest = current.find((r) => r.scope.mode === "inquiry");
  // The log is read in full each time, so it is only polled while a run can still add to it.
  const pending = Boolean(latest && (isActive(latest) || latest.final_available));
  const log = useQuery({ queryKey: ["inquiry-log"], queryFn: readInquiryLog, refetchInterval: (query) => (pending && !query.state.data?.findings.some((f) => f.run_id === latest?.id) ? 3000 : false) });
  const board = log.data ?? emptyInquiryLog;
  const recent = lastRun(board);
  // A question of an earlier run opens with the result that it came from.
  const asked = search.item?.startsWith("q-") ? board.entries.find((e) => `q-${e.item.id}` === search.item) : undefined;
  const finding = (asked && !recent?.inquiry?.inquiries.some((q) => q.id === asked.item.id) ? board.findings.find((f) => f.run_id === asked.run_id) : undefined) ?? recent;
  // A high alert shows as soon as the interim result holds it, not only when the run is done.
  const running = busy?.scope.mode === "inquiry" ? busy : undefined;
  const interim = useQuery({ queryKey: ["run", running?.id, "alert", running?.progress.requests], enabled: Boolean(running?.partial_available), queryFn: () => getRunResult({ data: { id: running?.id ?? "" } }), placeholderData: (before) => before });
  const alerting = running && interim.data?.ok ? interim.data.data.finding : null;

  async function start(days: DiscoveryDays) {
    setStarting(true);
    try {
      const answer = await startRun({ data: { question: "", inquiryDays: days } });
      if (!answer.ok) toast.error(PROBLEM[answer.problem]);
      await client.invalidateQueries({ queryKey: ["runs"] });
      if (answer.ok) await navigate({ search: {}, replace: true });
    } catch { toast.error("Discovery could not start"); } finally { setStarting(false); }
  }
  async function recover(id: string) {
    try {
      const result = await getRunResult({ data: { id } });
      if (result.ok && result.data.finding?.inquiry) await rememberInquiryFinding(result.data.finding);
      await log.refetch();
    } catch { toast.error("The result could not be saved"); }
  }
  async function exportBoard() {
    try {
      if (!(await Promise.all(board.findings.map(verifyAuditDigest))).every(Boolean)) throw new Error("Digest mismatch");
      await deliverFile(new Blob([JSON.stringify(await historyExport(board), null, 2)], { type: "application/json;charset=utf-8" }), "sil-explorer-discovery-all-runs.json");
    } catch { toast.error("Export refused: verification failed or export unavailable"); }
  }

  if (starting || running) return (
    <div>
      {running ? <div className="pt-4"><RunProgress run={running} stopping={stopping} onStop={() => { setStopping(true); void cancelRun({ data: { id: running.id } }).then(() => client.invalidateQueries({ queryKey: ["runs"] })).catch(() => toast.error("Cancellation failed")).finally(() => setStopping(false)); }} /></div>
        : <Working title="Getting ready" now="Starting the discovery. The first time takes a little longer, because the research engine loads in your browser." />}
      {alerting && <HighAlert finding={alerting} className="mt-4" />}
      <p className="mt-4 text-sm leading-relaxed text-muted-foreground">Your result appears here when the discovery is done.{recent && <> Until then you can read <Link to="/result/$id" params={{ id: recent.run_id }} className="font-medium text-foreground underline underline-offset-4">the previous one</Link>.</>}</p>
    </div>
  );
  const lost = latest && latest.id !== recent?.run_id && !isActive(latest) ? <Unfinished run={latest} recover={latest.final_available && !board.findings.some((f) => f.run_id === latest.id) ? () => void recover(latest.id) : null} /> : null;
  if (log.isPending) return <Working title="Opening your last discovery" />;
  if (search.view === "questions" && !asked) return <QuestionBoard board={board} failed={log.isError} />;
  if (!finding || search.view === "new") return <><Start busy={busy} onStart={(days) => void start(days)}>{lost}</Start>{finding && <ActionBar back={{}} label="Last result" />}</>;
  const more: Act[] = [
    { title: "All questions", icon: ListChecks, hint: `${board.entries.length} on this device, also from earlier runs.`, run: () => void navigate({ search: { view: "questions" } }) },
    { title: "Export all runs", icon: FileDown, hint: "Every run, every question and your notes (raw JSON).", run: () => void exportBoard() },
  ];
  return <ResultLayers finding={finding} id={finding.run_id} search={search} name="Discovery" fresh={{ label: "New", run: () => void navigate({ search: { view: "new" } }) }} more={more}>{lost}</ResultLayers>;
}
