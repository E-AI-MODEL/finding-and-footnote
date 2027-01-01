import { Link } from "@tanstack/react-router";
import { Fragment, useState } from "react";
import { Plus } from "lucide-react";
import { toast } from "sonner";

import { newsCard } from "@/lib/sil.cards";
import { useFeed } from "@/lib/sil.feed";
import { formatMoment } from "@/lib/sil.format";
import { LEVELS, newsDay, newsRows, type News, type NewsRow } from "@/lib/sil.news";
import { knownText, type Mark } from "@/lib/sil.known";
import { matchesIn, placeOf, type Match } from "@/lib/sil.mine";
import { NOTHING, setSoftware, useRemembered } from "@/lib/sil.remember";
import type { Finding } from "@/lib/sil.schema";
import { FindingFilters,useWindow } from "./FindingFilters";
import { cardId, Digest } from "./Digest";
import { Disclosure } from "./Disclosure";
import { EffectView } from "./EffectView";
import { BringBack } from "./PutAway";
import { Drawing } from "./RecordTrail";
import { SeverityScale } from "./SeverityScale";
import { TakeCard } from "./TakeCard";
import { YourVersion } from "./YourVersion";

const ON_TOP = ["What can happen", "Affected products"];      // the card opens with these
const NO_NAMES: string[] = [];
const OPEN = 3;      // the rest of a group is one tap away
const source = (url: string, name: string) => (url ? <a href={url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-4">{name}<span className="sr-only"> (opens in a new window)</span></a> : <span className="font-medium">{name}</span>);

/** The top of a card: what kind of news, from which day, who has it and who does not, and how severe it is. */
export function NewsTop({ n, title, mark }: { n: News; title: string; mark?: Mark | undefined }) {
  return (
    <>
      <div className="sil-reader-heading"><p className="sil-section-tag">{title}{mark && mark.state !== "known" && <span className="text-brand"> · {mark.state === "new" ? "New" : "Changed"}</span>}{mark?.state === "known" && " · Seen before"}</p><p className="sil-section-tag">{newsDay(n)}</p></div>
      {n.trail && <Drawing records={n.trail} />}
      <h3 className="mt-4 text-lg leading-snug font-semibold break-words">{n.title}</h3>
      {mark?.state === "changed" && <p className="mt-2 text-[15px] leading-relaxed break-words"><span className="font-semibold">What changed since your last check: </span>{mark.changes.join(" ")}</p>}
      {!n.title.includes(n.record) && <p className="mt-1.5 font-mono text-xs text-muted-foreground">{n.record}{(n.records?.length ?? 1) > 1 && ` and ${(n.records?.length ?? 1) - 1} more`}</p>}
      <SeverityScale rating={n.rating} className="mt-2.5" />
      {n.effect && <EffectView effect={n.effect} heaviest={(n.records?.length ?? 1) > 1} className="mt-3" />}
    </>
  );
}

/** The link opens a page to read; what was checked is a file. Both are named, so that somebody can compare the checksum. */
const fileRead = (file: string | null | undefined) => (file ? <span className="block text-xs text-muted-foreground">{source(file, "The file that was read")}</span> : null);

const Rows = ({ rows }: { rows: NewsRow[] }) => (
  <dl className="mt-3 space-y-2.5 text-[15px] leading-relaxed">
    {rows.map(([label, text, sources]) => (
      <div key={label}>
        <dt className="font-semibold">{label}</dt>
        <dd className="break-words">{text}{sources?.length ? <span className="mt-0.5 block text-sm text-muted-foreground">Source: {sources.map((s, i) => <Fragment key={s.url}>{i > 0 && ", "}{source(s.url, s.publisher)}</Fragment>)}</span> : null}</dd>
      </div>
    ))}
  </dl>
);

/** What can happen, to which products and what to do stand in sight, the same on every card. What the record says about your own version comes with it. Everything else, with the evidence, is one tap away. */
function Card({ n, mark, yours, added, readAt, place, inDigest, onUse }: { n: News; place: "page" | "away" | null; inDigest: boolean; mark: Mark | undefined; yours: Match[]; added: Match[]; readAt: string | null; onUse: (name: string) => void }) {
  const title = LEVELS.find(([level]) => level === n.level)?.[1] ?? "News";
  const { use } = n;
  // With only WordPress on the list, the plugin itself can still be added, and then its version.
  const asks = Boolean(use) && added.length === 0 && yours.every((m) => m.answer === "wide");
  const rows = newsRows(n).filter(([label]) => !ON_TOP.includes(label));
  // Without an effect to read, why it matters takes that place.
  const inSight = (label: string) => label === "What to do" || (!n.effect && label === "Why it matters");
  return (
    <li id={cardId(n)} tabIndex={-1} className="sil-case-reader sil-news-card scroll-mt-24 outline-hidden">
      <NewsTop n={n} title={title} mark={mark} />
      {yours.length > 0 && <YourVersion matches={yours} />}
      <Rows rows={rows.filter(([label]) => inSight(label))} />
      <Disclosure label="The whole story, and how we know" className="mt-3 text-sm">
        <Rows rows={rows.filter(([label]) => !inSight(label) && (!inDigest || label !== "In short"))} />
        <ol className="mt-4 space-y-3 border-l pb-1 pl-4 leading-relaxed">
          {n.steps.map((s) => <li key={s.sha256 + s.at}><p>{source(s.url, formatMoment(s.at) ?? s.at)}</p><p className="break-words">{s.text}</p>{fileRead(s.file)}</li>)}
          {[...n.confirmed, ...n.behind].map((p) => <li key={p.publisher + p.text}><p>{source(p.url, p.publisher)}</p><p className="break-words">{p.text}</p>{fileRead(p.file)}</li>)}
        </ol>
        <p className="mt-3"><Link to="/trace" search={{ q: n.record }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Follow {n.record}</Link></p>
      </Disclosure>
      {added.length > 0 && <YourVersion matches={added} />}
      {(asks || readAt) && (
        <div className="mt-3 flex flex-wrap items-center gap-x-4 border-t pt-1.5">
          {asks && use && <button type="button" onClick={() => onUse(use)} className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 text-sm font-medium"><Plus className="size-4 shrink-0 text-brand" aria-hidden="true" /><span>I use this<span className="sr-only">: {use}</span></span></button>}
          {place === "away" && <BringBack id={n.id} name={n.record} />}
          {readAt && <TakeCard card={() => newsCard(n, readAt)} id={n.id} name={n.record} away={place === "page"} className="ml-auto" />}
        </div>
      )}
    </li>
  );
}

type Group = { name: string; rows: News[]; note: string | null };

/** News about the visitor's own software first, then the rest by level. Without a list only the levels are left. */
function groups(all: News[], matches: (n: News) => Match[]): Group[] {
  const found = all.map((n) => ({ n, matches: matches(n) })).filter((x) => x.matches.length > 0).toSorted((a, b) => placeOf(a.matches) - placeOf(b.matches));
  const mine = found.map(({ n }) => n);
  const hit = found.filter((x) => x.matches.some((m) => m.answer === "affected")).length;
  const rest = all.filter((n) => !mine.includes(n));
  const note = mine.length === all.length ? "All news here is about software you use." : `${mine.length} of these ${all.length} ${mine.length === 1 ? "is" : "are"} about software you use.`;
  const listed = hit > 0 ? ` ${hit === 1 ? "One lists" : `${hit} list`} the version that you run as affected.` : "";
  return [{ name: "About your software", rows: mine, note: note + listed }, ...LEVELS.map(([level, name]) => ({ name, rows: rest.filter((n) => n.level === level), note: null }))].filter((g) => g.rows.length > 0);
}

/** What the reading order of the news depends on in this browser: what was seen before or put away, and the software somebody uses. */
export function useNewsOrder(finding: Pick<Finding, "fixes"> & Partial<Pick<Finding, "run_id">>, added: string[] = NO_NAMES) {
  const { software, packages, marks } = useRemembered();
  const feed = useFeed();
  // Only the latest news has marks. Somebody who asks for one CVE, or opens an older result, sees all of it.
  const latest = marks !== null && marks.run === finding.run_id;
  const of = latest ? marks.of : {};
  const settled = software.filter((s) => !added.includes(s.name));
  const before = (n: News) => matchesIn(n, { software: settled, packages });
  const away = latest ? (finding.fixes ?? []).filter((n) => feed.some((item) => item.key === n.id && item.away)) : [];
  const here = (finding.fixes ?? []).filter((n) => !away.includes(n));
  // What was seen before and did not change stands folded, so the page shows what is new. News about a version that you run stays in sight.
  const seen = here.filter((n) => of[n.id]?.state === "known" && !before(n).some((m) => m.answer === "affected"));
  const parts = groups(here.filter((n) => !seen.includes(n)), before);
  return { software, of, latest, before, away, here, seen, parts, told: knownText(Object.values(of)) };
}

/** Every news item in full, one under the other, to read or to pass on. With `only` it is one card. A high alert is confirmed in a second place and rated high, or used in attacks; one source says so. */
export function NewsView({ finding, only }: { finding: Pick<Finding, "fixes"> & Partial<Pick<Finding, "sources" | "run_id" | "final" | "observed_at">>; only?: string }) {
  // Added from a card on this page: that card stays where it is while somebody reads, and goes first the next time.
  const [added, setAdded] = useState<string[]>([]);
  const { software, of, latest, before, away, here, seen, parts: original, told } = useNewsOrder(finding, added);
  const filters=useWindow(original.flatMap(p=>p.rows),Date.parse(finding.observed_at??""));
  // While it is still looking a card can still change, so it can be taken along once the search is done.
  const readAt = finding.final && finding.observed_at ? finding.observed_at : null;
  const parts=!readAt || filters.news.length<=1 || filters.items.length===filters.news.length ? original : original.map(p=>({...p,rows:p.rows.filter(n=>filters.items.includes(n))})).filter(p=>p.rows.length);
  const digest = readAt !== null && here.length - seen.length > 1;
  function use(name: string) {
    if (!setSoftware(name, true)) {
      toast.error("Your list is full. Clear it under Remember first.");
      return;
    }
    setAdded((before) => [...before, name]);
    toast.success(`${name} is on your list. News about it comes first from now on.`);
  }
  const cards = (part: News[], place: "page" | "away" | null = latest ? "page" : null) => <ul className="space-y-5">{part.map((n) => <Card key={n.id} n={n} place={place} mark={of[n.id]} yours={before(n)} added={matchesIn(n, { software: software.filter((s) => added.includes(s.name)), packages: NOTHING.packages })} inDigest={digest && only === undefined} readAt={readAt} onUse={use} />)}</ul>;
  if (only !== undefined) {
    const one = (finding.fixes ?? []).filter((n) => n.id === only);
    return cards(one, away.some((n) => n.id === only) ? "away" : latest ? "page" : null);
  }
  return <>{readAt && filters.news.length>1&&<><FindingFilters state={filters}/>{parts.length===0&&<p>No matching findings.</p>}</>}{told && <p role="status" className="mb-3 text-[15px]">{told}</p>}{digest && parts.length>0 && <Digest finding={seen.length + away.length > 0 || filters.items.length!==filters.news.length ? { ...finding, fixes: parts.flatMap((p) => p.rows) } : finding} news={parts.flatMap((p) => p.rows)} at={readAt} />}{parts.map(({ name, rows, note }) => (
    <section key={name} aria-label={name} {...(rows.some((n) => n.level === "alert") ? { role: "alert" } : {})} className="mb-5">
      {note && <p className="mb-3 text-[15px]"><span className="font-semibold">{name}.</span> {note}</p>}
      {cards(rows.slice(0, OPEN))}
      {rows.length > OPEN && <Disclosure label={`${rows.length - OPEN} more: ${name.toLowerCase()}`} className="panel mt-5 text-sm"><div className="py-3">{cards(rows.slice(OPEN))}</div></Disclosure>}
    </section>
  ))}
    {original.length === 0 && seen.length + away.length > 0 && <p className="mb-5 text-[15px]">That was all the news of this check. What you saw or put away is below.</p>}
    {seen.length > 0 && <Disclosure label={`Seen before, and unchanged (${seen.length})`} className="panel mb-5 text-sm"><div className="py-3">{cards(seen)}</div></Disclosure>}
    {away.length > 0 && <Disclosure label={`Put away (${away.length})`} className="panel mb-5 text-sm"><div className="py-3">{cards(away, "away")}</div></Disclosure>}</>;
}
