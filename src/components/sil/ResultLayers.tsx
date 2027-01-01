import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { useState, type ReactNode } from "react";

import { brief } from "@/lib/sil.brief";
import { briefCard } from "@/lib/sil.cards";
import { effectOf } from "@/lib/sil.effect";
import { emptyInquiryLog, inquiryStatus } from "@/lib/sil.inquiry";
import { itemsOf, KINDS, MOST, topItems, type Item } from "@/lib/sil.items";
import { runTitle, sourceWarnings } from "@/lib/sil.labels";
import { useRuns } from "@/lib/sil.latest";
import type { Finding, ReportEngine } from "@/lib/sil.schema";
import { onlyCve } from "@/lib/sil.start";
import { resultTrail } from "@/lib/sil.trail";
import { useFeed } from "@/lib/sil.feed";
import { ActionBar, type Layer } from "./ActionBar";
import { ActionMenu, type Act } from "./ActionMenu";
import { EffectView } from "./EffectView";
import { EvidenceView } from "./EvidenceView";
import { ExportMenu } from "./ExportMenu";
import { useGoldHistory } from "./GoldView";
import { ItemRow } from "./ItemRow";
import { ItemView } from "./ItemView";
import { NewsView, useNewsOrder } from "./NewsView";
import { statusWord, useBoard } from "./QuestionView";
import { ReadAt } from "./ReadAt";
import { RecordTrail } from "./RecordTrail";

export type Search = Layer & { ref?: string | undefined; proof?: boolean | undefined };
type Props = { finding: Finding; id: string; search: Search; name: string; status?: string | null; fresh?: { label: string; run: () => void }; more?: Act[]; engine?: ReportEngine | null | undefined; imported?: boolean; children?: ReactNode };
const SHOWN = 20;
const HEAD: Partial<Record<(typeof KINDS)[number], string>> = { "Golden nugget": "Golden nuggets", Deadline: "Deadlines", Missing: "Silently missing", Difference: "Differences", Change: "Changes", Question: "Questions", "AI product page": "Changed pages about AI products", "Raw text": "Raw text finds" };

/** The items in the order of this visitor: news about their own software first, and what they saw or put away only in the whole list. */
function useItems(finding: Finding): { items: Item[]; words: (item: Item) => string | null } {
  const order = useNewsOrder(finding);
  const feed = useFeed();
  const runs = useRuns();
  const history = useGoldHistory(finding);
  const board = (useBoard().data ?? emptyInquiryLog).entries;
  const news = order.parts.flatMap((p) => p.rows.map((n) => n.id));
  const place = (i: Item) => (i.body.type === "news" && news.includes(i.body.news.id) ? news.indexOf(i.body.news.id) : Infinity);
  const wide = finding.scope.mode === "nuggets" && finding.scope.identifiers.length === 0;
  const old = (i: Item) => (i.body.type === "news" ? place(i) === Infinity : i.body.type === "gold" && wide && order.latest && (Boolean(history?.[i.body.gold.id]) || feed.some((x) => i.body.type === "gold" && x.key === i.body.gold.id && x.away)));
  const items = itemsOf(finding).map((i) => (old(i) ? { ...i, minor: true } : i)).toSorted((a, b) => (a.kind === "News" && b.kind === "News" ? (place(a) === place(b) ? 0 : place(a) - place(b)) : 0));
  const words = (i: Item): string | null => {
    const looked = runs.some((r) => r.origin?.item === i.key && (i.body.type === "question" || r.origin.run === finding.run_id));
    if (i.body.type === "question") {
      const entry = board.find((e) => i.body.type === "question" && e.item.id === i.body.question.id);
      return statusWord(entry ? inquiryStatus(entry) : i.body.question.status === "open" ? "open" : "answered", looked);
    }
    if (looked) return "Looked into";
    if (i.body.type === "gold") return history?.[i.body.gold.id] ? "Seen before" : null;
    if (i.body.type !== "news") return null;
    const { news: n } = i.body;
    if (order.away.includes(n)) return "Put away";
    if (order.before(n).length > 0) return "You use this";
    const mark = order.of[n.id];
    return mark ? { new: "New", changed: "Changed", known: "Seen before" }[mark.state] : null;
  };
  return { items, words };
}

/** One kind in the whole list. A long one shows its first lines, and the rest on a tap. */
function KindList({ kind, items, words }: { kind: Item["kind"]; items: Item[]; words: (item: Item) => string | null }) {
  const [all, setAll] = useState(false);
  if (items.length === 0) return null;
  return (
    <section aria-label={HEAD[kind] ?? kind} className="panel">
      <div className="panel-head"><h2 className="text-base font-semibold">{HEAD[kind] ?? kind}</h2><p className="text-xs text-muted-foreground">{items.length}</p></div>
      <ul className="sil-item-list">{(all ? items : items.slice(0, SHOWN)).map((i) => <ItemRow key={i.key} tag={i.records[0] ?? i.kind} aside={words(i)} title={i.title} text={i.why} to={{ item: i.key, view: "all" }} />)}</ul>
      {!all && items.length > SHOWN && <button type="button" onClick={() => setAll(true)} className="min-h-11 w-full cursor-pointer border-t text-left text-sm font-medium underline underline-offset-4">Show {items.length - SHOWN} more</button>}
    </section>
  );
}

/** A result in layers: the overview, one item, the whole list and the evidence. Every function shows its result with this. */
export function ResultLayers({ finding, id, search, name, status = null, fresh, more = [], engine, imported = false, children }: Props) {
  const navigate = useNavigate();
  const { items, words } = useItems(finding);
  const top = topItems(items);
  const { item, view } = search;
  const chosen = items.find((i) => i.key === item);
  if (view === "evidence" || search.ref !== undefined || search.proof) {
    return <EvidenceView finding={finding} evidenceRef={search.ref} imported={imported} proof={search.proof === true} back={{ item: chosen?.key }}
      onProof={(on) => void navigate({ to: ".", search: { item, view: "evidence", ref: search.ref, proof: on ? true : undefined }, replace: true, resetScroll: false })}
      onEvidence={(ref) => void navigate({ to: ".", search: { item, view: "evidence", ref, proof: search.proof }, hash: "evidence", replace: true, resetScroll: false })} />;
  }
  if (chosen) return <ItemView key={chosen.key} item={chosen} items={items} list={view === "all" ? items : top.includes(chosen) ? top : items} finding={finding} id={id} layer={{ item, view }} words={words} />;
  if (item === "news") return <div className="pt-4"><h1 className="mb-4 page-title">The news in full</h1><NewsView finding={finding} /><ActionBar back={{ view: "all" }} label="All" /></div>;
  if (view === "all") return (
    <div className="page-panels pt-4">
      <h1 className="page-title">All {items.length} {items.length === 1 ? "item" : "items"}</h1>
      {(finding.fixes ?? []).length > 1 && <ul className="panel"><ItemRow tag="Digest" title="Read all news on one page" text="In everyday words, ready to pass on." to={{ item: "news", view: "all" }} /></ul>}
      {KINDS.map((kind) => <KindList key={kind} kind={kind} items={items.filter((i) => i.kind === kind)} words={words} />)}
      {items.length === 0 && <p className="text-[15px]">Nothing came out of this check.</p>}
      <ActionBar back={{}} label="Overview" />
    </div>
  );

  const summary = brief(finding);
  const cve = onlyCve(finding), trail = resultTrail(finding);
  // The headline is often one of the items. It then opens that item, and does not stand in the list below it a second time.
  const lead = top.find((i) => i.title === summary.headline);
  const rows = top.filter((i) => i !== lead);
  const effect = lead?.body.type === "news" ? null : effectOf(finding, cve);
  const missed = finding.final ? [...new Set(sourceWarnings(finding).map((w) => w.source))] : [];
  const checked = finding.scope.examined_records.filter((r) => r.startsWith("CVE-")).length || finding.scope.examined_records.length;
  const capped = finding.scope.mode === "keyword" && finding.scope.matched > checked && checked > 0;
  return (
    <div className="page-panels pt-4">
      <section aria-label="Overview" className="panel panel-working">
        <div className="-mt-2 flex items-center justify-between gap-3 border-b">
          <p className="sil-section-tag min-w-0 truncate">{name}</p>
          <div className="flex shrink-0 items-center gap-5">
            {fresh && <button type="button" onClick={fresh.run} className="min-h-11 cursor-pointer text-sm font-medium">{fresh.label}</button>}
            {finding.final && <ExportMenu finding={finding} id={id} engine={engine} imported={imported} card={() => briefCard(finding, summary, name, trail)} />}
            <ActionMenu label="More" name="this result" acts={more} />
          </div>
        </div>
        <h1 className="mt-4 text-xl leading-tight font-semibold text-pretty break-words sm:text-2xl">{summary.headline}</h1>
        {lead?.why && <p className="mt-2 text-[15px] leading-relaxed break-words line-clamp-3">{lead.why}</p>}
        {finding.scope.mode === "nuggets" && !finding.fixes?.length && <p className="mt-2 text-[15px] leading-relaxed">{cve
          ? `NVD gives no later record that speaks about the fix of ${cve}, and the record itself names no withdrawn fix or attack. That does not prove that the fix is enough.`
          : "Nothing this time that stands on a record of the last days."}</p>}
        {!lead && trail && <div className="mt-3"><RecordTrail trail={trail} /></div>}
        {effect && <EffectView effect={effect} className="mt-3" />}
        {capped && <p className="mt-3 border-l-2 border-(--dossier-red) pl-3 text-sm leading-relaxed">This covers {checked} of {finding.scope.matched.toLocaleString("en-GB")} records about {runTitle(finding.scope)}. For a full answer, look up one CVE number or a more exact product name.</p>}
        {lead && <Link to="." search={{ item: lead.key }} className="press mt-4 inline-flex min-h-12 w-full items-center justify-center gap-2 rounded-lg action px-5 text-[15px] font-semibold sm:w-auto">{lead.body.type === "question" ? "Look at this question" : "See what this means"} <ArrowRight className="size-4" aria-hidden="true" /></Link>}
        {finding.final && <ReadAt at={finding.observed_at} className="mt-3" />}
        {status && <p className="mt-1 text-xs font-medium">{status}.</p>}
        {missed.length > 0 && <p className="mt-1 text-xs text-muted-foreground">Not everything could be read: {missed.join(", ")}.</p>}
      </section>
      {children}
      {(rows.length > 0 || items.length > 0) && (
        <section aria-label={lead ? "Also in this result" : "What came out"} className="panel">
          {rows.length > 0 && <div className="panel-head"><h2 className="text-base font-semibold">{lead ? "Also in this result" : "Where to start"}</h2></div>}
          <ul className="sil-item-list">{rows.slice(0, lead ? MOST - 1 : MOST).map((i) => <ItemRow key={i.key} tag={i.kind} aside={words(i)} title={i.title} text={i.why} to={{ item: i.key }} />)}</ul>
          {(items.length > top.length || (finding.fixes ?? []).length > 1) && <p className="border-t"><Link to="." search={{ view: "all" }} className="flex min-h-12 items-center justify-between text-sm font-medium">Show all {items.length}<ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></Link></p>}
        </section>
      )}
      <p className="panel"><Link to="." search={{ view: "evidence" }} className="flex min-h-12 items-center justify-between text-sm font-medium">How we know this<ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></Link></p>
    </div>
  );
}
