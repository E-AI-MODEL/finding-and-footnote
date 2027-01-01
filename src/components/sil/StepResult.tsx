import { queryOptions, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { toast } from "sonner";

import { deeperGain } from "@/lib/deep-search";
import { formatMoment } from "@/lib/sil.format";
import { inquiryStatus, reviewInquiry, type InquiryEntry, type InquiryStatus } from "@/lib/sil.inquiry";
import { itemsOf, topItems } from "@/lib/sil.items";
import { endedText, runTitle } from "@/lib/sil.labels";
import { getRunResult } from "@/lib/sil.engine";
import type { Finding, RunStatus } from "@/lib/sil.schema";

const several = (n: number, one: string, more: string) => (n === 1 ? `1 ${one}` : `${n} ${more}`);
const SETTLE: [InquiryStatus, string][] = [["confirmed", "Confirmed"], ["refuted", "Refuted"], ["unconfirmed", "Still unclear"]];

/** The visitor decides what a follow-up means for the question. A yes or a no needs a result that read the same record. */
function Decide({ entry, after }: { entry: InquiryEntry; after: Finding }) {
  const client = useQueryClient();
  const now = inquiryStatus(entry);
  const same = after.final && after.integrity?.verification.state === "verified" && after.evidence.some((e) => e.record === entry.item.subject);
  async function decide(status: InquiryStatus) {
    try {
      await reviewInquiry(entry.item.id, status, `Decided after the follow-up of ${after.observed_at.slice(0, 10)}.`, same ? after : undefined);
      await client.invalidateQueries({ queryKey: ["inquiry-log"] });
      toast.success("Your decision is kept on this device.");
    } catch (error) { toast.error(error instanceof Error ? error.message : "Your decision could not be saved"); }
  }
  return (
    <div className="mt-4 border-t pt-3">
      <p className="text-[15px] font-semibold">What do you make of it?</p>
      <div role="group" aria-label="Your decision" className={`mt-2 grid divide-x divide-input overflow-hidden rounded-lg border border-input ${same ? "grid-cols-3" : "grid-cols-1"}`}>
        {SETTLE.filter(([status]) => same || status === "unconfirmed").map(([status, label]) => <button key={status} type="button" aria-pressed={now === status} onClick={() => void decide(status)} className={`min-h-11 cursor-pointer px-1 text-sm font-medium ${now === status ? "chosen" : "hover:bg-accent"}`}>{label}</button>)}
      </div>
      {!same && <p className="mt-1.5 text-xs text-muted-foreground">This step did not read {entry.item.subject ?? "the same record"} itself, so it cannot confirm or refute the question.</p>}
    </div>
  );
}

export const stepQuery = (run: RunStatus | undefined) => queryOptions({ queryKey: ["run", run?.id, "step", run?.updated_at], enabled: Boolean(run && (run.final_available || run.partial_available)), queryFn: () => getRunResult({ data: { id: run?.id ?? "" } }) });

/** What one follow-up brought to the item that it began from. Counted from checked results only, and what an earlier step brought already does not count again. */
export function StepResult({ run, start, earlier, entry, number }: { run: RunStatus; start: Finding; earlier: RunStatus[]; entry: InquiryEntry | undefined; number: number }) {
  const result = useQuery(stepQuery(run));
  const had = [start, ...useQueries({ queries: earlier.map(stepQuery) }).flatMap((q) => (q.data?.ok && q.data.data.finding ? [q.data.data.finding] : []))];
  const after = result.data?.ok ? result.data.data.finding : null;
  if (!after) {
    const ended = endedText(run);
    return <section aria-label={`Step ${number}`} className="panel panel-working"><p className="sil-section-tag">Step {number} · {runTitle(run.scope)}</p>{!result.isFetching && <p role="status" className="mt-2 text-[15px]"><span className="font-semibold">{ended.title}. </span>{ended.text || "There is no result."}</p>}</section>;
  }
  const before: Finding = { ...start, comparisons: had.flatMap((f) => f.comparisons), evidence: had.flatMap((f) => f.evidence), scope: { ...start.scope, examined_records: had.flatMap((f) => f.scope.examined_records) } };
  const gain = deeperGain(before, after);
  const lines = [
    gain.differences > 0 ? several(gain.differences, "new difference or change", "new differences or changes") : null,
    gain.records.length > 0 ? `${several(gain.records.length, "new record read", "new records read")}: ${gain.records.slice(0, 4).join(", ")}${gain.records.length > 4 ? ` and ${gain.records.length - 4} more` : ""}` : null,
    gain.evidence > 0 ? several(gain.evidence, "new piece of evidence", "new pieces of evidence") : null,
  ].filter((line) => line !== null);
  const told = new Set(had.flatMap(itemsOf).map((i) => i.title));
  const fresh = topItems(itemsOf(after).filter((i) => !told.has(i.title)), 3);
  return (
    <section aria-label={`Step ${number}`} className="panel panel-working">
      <p className="sil-section-tag">Step {number} · {runTitle(after.scope)} · {formatMoment(after.observed_at)}</p>
      <h2 className="mt-2 text-lg font-semibold">{lines.length > 0 ? "What this step added" : "This step brought nothing new"}</h2>
      {lines.length > 0 && <ul className="mt-1 list-disc pl-5 text-[15px] leading-relaxed">{lines.map((line) => <li key={line} className="break-words">{line}</li>)}</ul>}
      {fresh.length > 0 && <ul className="sil-item-list mt-2 border-t">{fresh.map((i) => <li key={i.key}><Link to="/result/$id" params={{ id: run.id }} search={{ item: i.key }} className="sil-item-row"><span className="min-w-0"><span className="sil-section-tag block">{i.kind}</span><span className="mt-1 block text-[15px] leading-snug font-medium break-words">{i.title}</span></span><ArrowRight className="size-4 shrink-0 text-(--dossier-red)" aria-hidden="true" /></Link></li>)}</ul>}
      <p className="border-t"><Link to="/result/$id" params={{ id: run.id }} className="inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">See this whole step</Link></p>
      {entry && <Decide entry={entry} after={after} />}
    </section>
  );
}
