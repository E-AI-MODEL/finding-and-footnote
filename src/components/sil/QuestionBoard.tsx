import { useState } from "react";

import { inquiryStatus, matchesInquiryAgent, reviewStatusSchema, type InquiryEntry, type InquiryLog, type InquiryStatus } from "@/lib/sil.inquiry";
import { ofQuestion } from "@/lib/sil.items";
import { useRuns } from "@/lib/sil.latest";
import { splitByRun } from "@/lib/sil.overview";
import { ActionBar } from "./ActionBar";
import { Disclosure } from "./Disclosure";
import { ItemRow } from "./ItemRow";
import { statusWord } from "./QuestionView";

const SHOWN = 20;

function Part({ title, entries, looked }: { title: string; entries: InquiryEntry[]; looked: ReadonlySet<string> }) {
  const [all, setAll] = useState(false);
  if (entries.length === 0) return null;
  return (
    <section aria-label={title} className="panel">
      <div className="panel-head"><h2 className="text-base font-semibold">{title}</h2><p className="text-xs text-muted-foreground">{entries.length}</p></div>
      <ul className="sil-item-list">{(all ? entries : entries.slice(0, SHOWN)).map((e) => { const i = ofQuestion(e.item); return <ItemRow key={i.key} tag={e.item.subject ?? i.kind} aside={statusWord(inquiryStatus(e), looked.has(i.key))} title={i.title} to={{ item: i.key, view: "questions" }} />; })}</ul>
      {!all && entries.length > SHOWN && <button type="button" onClick={() => setAll(true)} className="min-h-11 w-full cursor-pointer border-t text-left text-sm font-medium underline underline-offset-4">Show {entries.length - SHOWN} more</button>}
    </section>
  );
}

/** Every question that Discovery asked on this device: one line each. The line opens the question. */
export function QuestionBoard({ board, failed }: { board: InquiryLog; failed: boolean }) {
  const [filter, setFilter] = useState<InquiryStatus | "all">("all");
  const [name, setName] = useState("");
  const looked = new Set(useRuns().flatMap((r) => (r.origin ? [r.origin.item] : [])));
  const named = board.entries.filter((e) => matchesInquiryAgent(e.item, name));
  const shown = named.filter((e) => filter === "all" || inquiryStatus(e) === filter);
  const { latest, earlier } = splitByRun(shown, board);
  const of = (kind: string) => latest.filter((e) => ofQuestion(e.item).kind === kind);
  return (
    <div className="page-panels pt-4">
      <h1 className="page-title">Questions</h1>
      {failed && <p role="alert">The saved questions on this device could not be read.</p>}
      {board.entries.length > 0 && (
        <Disclosure label={name || filter !== "all" ? "Filter (active)" : "Filter"} className="panel text-sm">
          <label htmlFor="question-name" className="font-medium">A name or number in the question</label>
          <div className="mt-1 flex gap-2">
            <input id="question-name" type="search" value={name} maxLength={100} onChange={(event) => setName(event.target.value)} placeholder="e.g. Copilot" className="min-h-11 w-full min-w-0 rounded-lg border bg-background px-3 text-base" />
            {name && <button type="button" className="min-h-11 rounded-lg border px-3" onClick={() => setName("")}>Clear</button>}
          </div>
          <div role="group" aria-label="Filter by status" className="mt-3 flex flex-wrap gap-1.5">
            {(["all", ...reviewStatusSchema.options] as const).map((value) => <button key={value} type="button" aria-pressed={filter === value} onClick={() => setFilter(value)} className={`min-h-11 cursor-pointer rounded-lg border px-3 font-medium capitalize ${filter === value ? "chosen" : "bg-card hover:bg-accent"}`}>{value} <span className="ml-0.5 font-mono">{value === "all" ? named.length : named.filter((e) => inquiryStatus(e) === value).length}</span></button>)}
          </div>
        </Disclosure>
      )}
      {!failed && shown.length === 0 && <p className="panel panel-working text-[15px]">{board.entries.length > 0 ? "No question fits this filter." : "No questions yet. A discovery asks them."}</p>}
      <Part title="From the last run" entries={of("Question")} looked={looked} />
      <Part title="Changed pages about AI products" entries={of("AI product page")} looked={looked} />
      <Part title="Raw text finds" entries={of("Raw text")} looked={looked} />
      <Part title="From earlier runs" entries={earlier} looked={looked} />
      <ActionBar back={{}} label="Discovery" />
    </div>
  );
}
