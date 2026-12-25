import { Link } from "@tanstack/react-router";
import { Fragment, useState } from "react";
import { Check, Plus } from "lucide-react";
import { toast } from "sonner";

import { formatMoment } from "@/lib/sil.format";
import { DECIDE, LEVELS, newsDay, newsRows, type News, type NewsRow } from "@/lib/sil.news";
import { mineIn, setSoftware, useRemembered } from "@/lib/sil.remember";
import type { Finding } from "@/lib/sil.schema";
import { Disclosure } from "./Disclosure";
import { Drawing } from "./RecordTrail";
import { SeverityScale } from "./SeverityScale";

const OPEN = 3;      // the rest of a group is one tap away
const source = (url: string, name: string) => (url ? <a href={url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-4">{name}<span className="sr-only"> (opens in a new window)</span></a> : <span className="font-medium">{name}</span>);

/** The top of a card: what kind of news, from which day, who has it and who does not, and how severe it is. */
export function NewsTop({ n, title, isNew = false }: { n: News; title: string; isNew?: boolean }) {
  return (
    <>
      <div className="sil-reader-heading"><p className="sil-section-tag">{title}{isNew && <span className="text-brand"> · New</span>}</p><p className="sil-section-tag">{newsDay(n)}</p></div>
      {n.trail && <Drawing records={n.trail} />}
      <h3 className="mt-4 text-lg leading-snug font-semibold break-words">{n.title}</h3>
      <SeverityScale rating={n.rating} className="mt-2.5" />
    </>
  );
}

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

/** Three layers: the news with its drawing, what somebody needs to decide, and who says it with the evidence. The first card stands open. */
function Card({ n, open, isNew, yours, onUse }: { n: News; open: boolean; isNew: boolean; yours: string[]; onUse: (name: string) => void }) {
  const title = LEVELS.find(([level]) => level === n.level)?.[1] ?? "News";
  const { use } = n;
  const rows = newsRows(n);
  const facts = (
    <>
      <Rows rows={rows.filter(([label]) => DECIDE.includes(label))} />
      <Disclosure label="Who that is, and how we know" className="sil-card-fold mt-3 text-sm">
        <Rows rows={rows.filter(([label]) => !DECIDE.includes(label))} />
        <ol className="mt-4 space-y-3 border-l pb-1 pl-4 leading-relaxed">
          {n.steps.map((s) => <li key={s.sha256 + s.at}><p>{source(s.url, formatMoment(s.at) ?? s.at)}</p><p className="break-words">{s.text}</p></li>)}
          {[...n.confirmed, ...n.behind].map((p) => <li key={p.publisher + p.text}><p>{source(p.url, p.publisher)}</p><p className="break-words">{p.text}</p></li>)}
        </ol>
        <p className="mt-3"><Link to="/trace" search={{ q: n.record }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Follow {n.record}</Link></p>
      </Disclosure>
    </>
  );
  return (
    <li className="sil-case-reader sil-news-card">
      <NewsTop n={n} title={title} isNew={isNew} />
      {open ? facts : <Disclosure label="What it means, and what to do" className="sil-card-fold mt-3 text-sm">{facts}</Disclosure>}
      {yours.length > 0 ? <p className="mt-2 flex min-h-11 items-center gap-2 border-t pt-2 text-sm"><Check className="size-4 shrink-0 text-brand" aria-hidden="true" />You use {yours.join(", ")}</p>
        : use ? <button type="button" onClick={() => onUse(use)} className="mt-2 flex min-h-11 w-full cursor-pointer items-center gap-2 border-t pt-2 text-left text-sm font-medium"><Plus className="size-4 shrink-0 text-brand" aria-hidden="true" /><span>I use this<span className="sr-only">: {use}</span></span></button> : null}
    </li>
  );
}

type Group = { name: string; rows: News[]; note: string | null };

/** News about the visitor's own software first, then the rest by level. Without a list only the levels are left. */
function groups(all: News[], isMine: (n: News) => boolean): Group[] {
  const mine = all.filter(isMine);
  const rest = all.filter((n) => !mine.includes(n));
  const note = mine.length === all.length ? "All news here is about software you use." : `${mine.length} of these ${all.length} ${mine.length === 1 ? "is" : "are"} about software you use.`;
  return [{ name: "About your software", rows: mine, note }, ...LEVELS.map(([level, name]) => ({ name, rows: rest.filter((n) => n.level === level), note: null }))].filter((g) => g.rows.length > 0);
}

/** Stands above everything else. A high alert is confirmed in a second place and rated high, or used in attacks; one source says so. */
export function NewsView({ finding }: { finding: Pick<Finding, "fixes"> & { run_id?: string } }) {
  const { software, fresh } = useRemembered();
  // Added from a card on this page: that card stays where it is while somebody reads, and goes first the next time.
  const [added, setAdded] = useState<string[]>([]);
  const settled = software.filter((s) => !added.includes(s.name));
  const parts = groups(finding.fixes ?? [], (n) => mineIn(n, settled).length > 0);
  const first = parts[0]?.rows[0];
  const isNew = (n: News) => fresh !== null && fresh.run === finding.run_id && fresh.ids.includes(n.id);
  function use(name: string) {
    if (!setSoftware(name, true)) {
      toast.error("Your list is full. Clear it under Remember first.");
      return;
    }
    setAdded((before) => [...before, name]);
    toast.success(`${name} is on your list. News about it comes first from now on.`);
  }
  const cards = (part: News[]) => <ul className="space-y-5">{part.map((n) => <Card key={n.id} n={n} open={n === first} isNew={isNew(n)} yours={mineIn(n, software)} onUse={use} />)}</ul>;
  return parts.map(({ name, rows, note }) => (
    <section key={name} aria-label={name} {...(rows.some((n) => n.level === "alert") ? { role: "alert" } : {})} className="mb-5">
      {note && <p className="mb-3 text-[15px]"><span className="font-semibold">{name}.</span> {note}</p>}
      {cards(rows.slice(0, OPEN))}
      {rows.length > OPEN && <Disclosure label={`${rows.length - OPEN} more: ${name.toLowerCase()}`} className="panel mt-5 text-sm"><div className="py-3">{cards(rows.slice(OPEN))}</div></Disclosure>}
    </section>
  ));
}
