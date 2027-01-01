import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";

import type { Nugget } from "@/lib/sil.alert";
import { questionCard } from "@/lib/sil.cards";
import { getRunResult } from "@/lib/sil.engine";
import { emptyInquiryLog, inquiryStatus, readInquiryLog, reviewChoices, reviewInquiry, reviewStatusSchema, type InquiryEntry, type InquiryStatus } from "@/lib/sil.inquiry";
import { isAgentPage } from "@/lib/sil.items";
import { useRuns } from "@/lib/sil.latest";
import { runTitle } from "@/lib/sil.labels";
import { plainQuestion } from "@/lib/sil.plain";
import type { Finding, InquiryItem } from "@/lib/sil.schema";
import { Disclosure } from "./Disclosure";
import { NuggetBody } from "./NuggetBody";
import { TakeCard } from "./TakeCard";

const LOSS = { temporal_loss: "Temporal loss", semantic_loss: "Semantic loss", instruction_loss: "Instruction loss", representation_divergence: "Representation divergence", delivery_gap: "Delivery gap" };
/** The engine writes these three parts in this fixed order: attention from others first, then the reason, then the harmless explanation. */
const textParts = (text: string): [string, string][] | null => {
  const m = /Others: (.+) Why it matters: (.+) Harmless if: (.+)$/s.exec(text);
  return m ? [["Are we the only ones?", m[1] ?? ""], ["Why it matters", m[2] ?? ""], ["Harmless if", m[3] ?? ""]] : null;
};
/** The readable page of a pinned raw file on GitHub. */
const pageUrl = (url: string) => url.replace(/^https:\/\/raw\.githubusercontent\.com\/([^/]+\/[^/]+)\/([0-9a-f]{40})\//, "https://github.com/$1/blob/$2/");

export const useBoard = () => useQuery({ queryKey: ["inquiry-log"], queryFn: readInquiryLog });
/** What stands behind a question in a list. "Looked into" says that a follow-up ran; it never says that the question is answered. */
export const statusWord = (status: InquiryStatus, looked: boolean): string => (status === "open" ? (looked ? "Looked into" : "Open") : status === "unconfirmed" ? "Still unclear" : `${status.charAt(0).toUpperCase()}${status.slice(1)}`);

/** Settles a question with a note of the visitor and, for a yes or a no, a separate result about the same subject. */
export function Settle({ entry }: { entry: InquiryEntry }) {
  const client = useQueryClient();
  const runs = useRuns();
  const [status, setStatus] = useState<InquiryStatus>(inquiryStatus(entry));
  const [note, setNote] = useState("");
  const [evidenceId, setEvidenceId] = useState("");
  const [saving, setSaving] = useState(false);
  async function save() {
    setSaving(true);
    try {
      const evidence = evidenceId ? await getRunResult({ data: { id: evidenceId } }) : null;
      await reviewInquiry(entry.item.id, status, note, evidence?.ok ? evidence.data.finding ?? undefined : undefined);
      setNote("");
      await client.invalidateQueries({ queryKey: ["inquiry-log"] });
    } catch (error) { toast.error(error instanceof Error ? error.message : "Review could not be saved"); } finally { setSaving(false); }
  }
  return (
    <div className="mt-2 grid gap-2">
      <label>Status <select className="ml-2 min-h-11 rounded border bg-background p-1" value={status} onChange={(event) => { const parsed = reviewStatusSchema.safeParse(event.target.value); if (parsed.success) setStatus(parsed.data); }}>{reviewChoices.map((s) => <option key={s}>{s}</option>)}</select></label>
      <label>Verification result <select className="mt-1 block min-h-11 w-full rounded border bg-background p-2" value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)}><option value="">No separate result selected</option>{runs.filter((r) => r.final_available && !r.imported && r.id !== entry.run_id).map((r) => <option key={r.id} value={r.id}>{runTitle(r.scope)} · {r.created_at.slice(0, 10)}</option>)}</select></label>
      <label>Review note<textarea className="mt-1 block w-full rounded border bg-background p-2" value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} /></label>
      <p className="text-xs text-muted-foreground">Confirmed and refuted are your decisions and need a separate verified result about the same subject. They do not establish a SIL loss.</p>
      <button type="button" className="min-h-11 w-fit rounded-lg action px-4 font-medium disabled:opacity-50" disabled={saving || !note.trim()} onClick={() => void save()}>Save review</button>
    </div>
  );
}

/** One question in full: what is asked, why, and on which evidence. What to do with it stands outside, where every item has its step. */
export function QuestionView({ q, finding, found }: { q: InquiryItem; finding: Finding; found: Nugget | undefined }) {
  const entry = (useBoard().data ?? emptyInquiryLog).entries.find((e) => e.item.id === q.id);
  const parts = q.origin.startsWith("nugget_") ? textParts(q.hypothesis) : null;
  const plain = plainQuestion(q.open_question, q.subject);
  const versions = isAgentPage(q) ? finding.evidence.filter((e) => q.evidence_refs.includes(e.ref)).toSorted((a, b) => (a.version_at ?? "").localeCompare(b.version_at ?? "")) : [];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2 border-b pb-2.5">
        <p className="sil-section-tag">{q.subject ?? "Source or method question"}</p>
        {entry && inquiryStatus(entry) !== "open" && <p className="text-sm font-medium capitalize">{inquiryStatus(entry)}</p>}
      </div>
      <h2 className="text-lg leading-snug font-semibold break-words">{plain}</h2>
      {q.answer && <p className="text-[15px] leading-relaxed break-words"><span className="font-semibold">Answer: </span>{q.answer}</p>}
      {found && <NuggetBody nugget={found} />}
      {parts ? <dl className="grid gap-2 text-sm leading-relaxed break-words sm:grid-cols-3">{parts.map(([label, text]) => <div key={label} className="tile"><dt className="font-medium">{label}</dt><dd className="mt-1 text-muted-foreground">{text}</dd></div>)}</dl>
        : <p className="text-[15px] leading-relaxed break-words"><span className="font-semibold">Why ask: </span>{q.hypothesis}</p>}
      <p className="text-[15px] leading-relaxed break-words"><span className="font-semibold">What to look for: </span>{q.next_step}</p>
      {versions.length > 0 && <p className="flex flex-wrap gap-x-5">{versions.map((e, i) => <a key={e.ref} href={pageUrl(e.source_url)} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">{i === 0 ? "Page before" : "Page after"}, {e.version_at?.slice(0, 10)}<span className="sr-only"> (opens in a new window)</span></a>)}</p>}
      <div>
        <Disclosure label="The exact question and its basis" className="text-sm text-muted-foreground">
          {plain !== q.open_question && <p className="leading-relaxed break-words"><span className="font-medium text-foreground">Exact question: </span>{q.open_question}</p>}
          <div className="mt-2 flex flex-wrap gap-1.5 text-xs">
            <span className="rounded-md bg-secondary px-2 py-1 capitalize">{q.origin.replaceAll("_", " ")}</span>
            {q.loss_form && <span className="rounded-md border border-brand/30 bg-brand-soft px-2 py-1 font-medium text-brand">{LOSS[q.loss_form]} candidate</span>}
            {q.related_phenomenon && <span className="rounded-md border px-2 py-1">{LOSS[q.related_phenomenon]}</span>}
          </div>
          <dl className="mt-3 grid gap-3 sm:grid-cols-2">
            {[["Evidence status now", q.evidence_status_now.replaceAll("_", " ")], ["Expected evidence", q.expected_evidence.replaceAll("_", " ")], ["Chain functions", q.chain_positions.join(", ") || "Not established"], ["Loss established by this run", "No"]].map(([label, value]) => <div key={label}><dt className="text-xs font-medium">{label}</dt><dd className="mt-0.5 text-foreground">{value}</dd></div>)}
          </dl>
          <p className="mt-2 break-all">Origin: {q.origin_id}</p>
          <p>{q.basis_ids.length} journal basis IDs · {q.seed_ids.length} native seed candidates · {q.evidence_refs.length} exported evidence references</p>
          {entry && <ul className="mt-2 list-disc pl-5">{entry.history.map((event, index) => <li key={`${event.at}-${index}`}>{event.status} · {event.at.slice(0, 10)} · {event.note}{event.evidence_run && ` · Evidence run ${event.evidence_run}`}</li>)}</ul>}
        </Disclosure>
        {entry && <Disclosure label="Settle it yourself" className="text-sm"><Settle entry={entry} /></Disclosure>}
      </div>
      {!q.origin.startsWith("nugget_") && <TakeCard card={() => questionCard(q, finding.evidence, finding.observed_at)} name={plain} className="justify-end border-t pt-1" />}
    </div>
  );
}
