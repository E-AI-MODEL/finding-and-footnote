import { Link } from "@tanstack/react-router";

import { formatMoment } from "@/lib/sil.format";
import { LEVELS, newsRows, type News } from "@/lib/sil.news";
import type { Finding } from "@/lib/sil.schema";
import { Disclosure } from "./Disclosure";

const OPEN = 3;      // the rest of a group is one tap away
const source = (url: string, name: string) => (url ? <a href={url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-4">{name}<span className="sr-only"> (opens in a new window)</span></a> : <span className="font-medium">{name}</span>);

/** Three layers: the news in one line with what to do, the facts to decide on, and the evidence. The first item stands open. */
function Item({ n, open }: { n: News; open: boolean }) {
  const rows = newsRows(n);
  const facts = (
    <>
      <dl className="mt-3 space-y-2.5 text-[15px] leading-relaxed">
        {rows.map(([label, text]) => <div key={label}><dt className="font-semibold">{label}</dt><dd className="break-words">{text}</dd></div>)}
      </dl>
      <Disclosure label="How we know" className="mt-3 text-sm">
        <ol className="space-y-3 border-l pl-4 leading-relaxed">
          {n.steps.map((s) => <li key={s.sha256 + s.at}><p>{source(s.url, formatMoment(s.at) ?? s.at)}</p><p className="break-words">{s.text}</p></li>)}
          {[...n.confirmed, ...n.behind].map((p) => <li key={p.publisher + p.text}><p>{source(p.url, p.publisher)}</p><p className="break-words">{p.text}</p></li>)}
        </ol>
        <p className="mt-3"><Link to="/trace" search={{ q: n.record }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Follow {n.record}</Link></p>
      </Disclosure>
    </>
  );
  return (
    <li className="py-4 first:pt-3">
      <p className="text-lg leading-snug font-semibold break-words">{n.title}</p>
      {open ? facts : (
        <>
          <p className="mt-1 text-[15px] leading-relaxed break-words">{n.impact}</p>
          <Disclosure label="What to do, and who says so" className="mt-2 text-sm">{facts}</Disclosure>
        </>
      )}
    </li>
  );
}

/** Stands above everything else. A high alert is confirmed in a second place and rated high, or used in attacks; one source says so. */
export function NewsView({ finding }: { finding: Pick<Finding, "fixes"> }) {
  const all = finding.fixes ?? [];
  return LEVELS.map(([level, title]) => {
    const rows = all.filter((n) => n.level === level);
    if (rows.length === 0) return null;
    const alert = level === "alert";
    const items = (part: News[]) => <ul className="divide-y">{part.map((n) => <Item key={n.id} n={n} open={n === all[0]} />)}</ul>;
    return (
      <section key={level} aria-label={title} {...(alert ? { role: "alert" } : {})} className={`mb-6 border-y ${alert ? "border-t-4 border-t-signal" : ""}`}>
        <h2 className={`pt-4 text-sm font-semibold ${alert ? "text-signal" : "text-muted-foreground"}`}>{title}{rows.length > 1 && ` (${rows.length})`}</h2>
        {items(rows.slice(0, OPEN))}
        {rows.length > OPEN && <Disclosure label={`${rows.length - OPEN} more`} className="mb-3 text-sm">{items(rows.slice(OPEN))}</Disclosure>}
      </section>
    );
  });
}
