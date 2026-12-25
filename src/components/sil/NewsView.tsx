import { Link } from "@tanstack/react-router";

import { formatMoment } from "@/lib/sil.format";
import { newsRows, type News } from "@/lib/sil.news";
import type { Finding } from "@/lib/sil.schema";
import { Disclosure } from "./Disclosure";

const source = (url: string, name: string) => (url ? <a href={url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-4">{name}<span className="sr-only"> (opens in a new window)</span></a> : <span className="font-medium">{name}</span>);

/** Three layers: the news in one line, four facts to decide on, and the evidence for whoever wants it. */
function Item({ n }: { n: News }) {
  return (
    <li className="py-5 first:pt-3">
      <p className="text-xl leading-snug font-semibold break-words">{n.title}</p>
      <dl className="mt-3 space-y-2.5 text-[15px] leading-relaxed">
        {newsRows(n).map(([label, text]) => (
          <div key={label}><dt className="font-semibold">{label}</dt><dd className="break-words">{text}</dd></div>
        ))}
      </dl>
      <Disclosure label="How we know" className="mt-3 text-sm">
        <ol className="space-y-3 border-l pl-4 leading-relaxed">
          {n.steps.map((s) => <li key={s.sha256}><p>{source(s.url, formatMoment(s.at) ?? s.at)}</p><p className="break-words">{s.text}</p></li>)}
          {[...n.confirmed, ...n.behind].map((p) => <li key={p.publisher + p.text}><p>{source(p.url, p.publisher)}</p><p className="break-words">{p.text}</p></li>)}
        </ol>
        <p className="mt-3"><Link to="/trace" search={{ q: n.record }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Follow {n.record}</Link></p>
      </Disclosure>
    </li>
  );
}

/** Stands above everything else. Confirmed by a second source is a high alert; one source is news and says so. */
export function NewsView({ finding }: { finding: Pick<Finding, "fixes"> }) {
  const all = finding.fixes ?? [];
  const groups = ([["High alert", all.filter((n) => n.level === "alert")], ["News from one source", all.filter((n) => n.level === "news")]] as const).filter(([, rows]) => rows.length > 0);
  return groups.map(([title, rows]) => (
    <section key={title} aria-label={title} {...(title === "High alert" ? { role: "alert" } : {})} className={`mb-6 border-y ${title === "High alert" ? "border-t-4 border-t-signal" : ""}`}>
      <h2 className={`pt-4 text-sm font-semibold ${title === "High alert" ? "text-signal" : "text-muted-foreground"}`}>{title}{rows.length > 1 && ` (${rows.length})`}</h2>
      <ul className="divide-y">{rows.map((n) => <Item key={n.id} n={n} />)}</ul>
    </section>
  ));
}
