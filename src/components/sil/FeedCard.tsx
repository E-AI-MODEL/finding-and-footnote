import { Link } from "@tanstack/react-router";

import { linksOf } from "@/lib/sil.card";
import { fileCard, type FeedItem } from "@/lib/sil.feed";
import { formatMoment } from "@/lib/sil.format";
import { Disclosure } from "./Disclosure";
import { Drawing } from "./RecordTrail";
import { SeverityScale } from "./SeverityScale";
import { TakeCard } from "./TakeCard";

/** One card of the feed, from any function. The top is enough to decide whether to open it. */
export function FeedCard({ item, cross }: { item: FeedItem; cross: boolean }) {
  const { card: c, state, changes } = item;
  const links = linksOf(c);
  return (
    <li tabIndex={-1} className="sil-case-reader sil-news-card outline-hidden">
      <div className="sil-reader-heading"><p className="sil-section-tag">{c.tag}{state && <span className="text-brand"> · {state === "new" ? "New" : "Changed"}</span>}</p>{c.day && <p className="sil-section-tag">{c.day}</p>}</div>
      {c.records && <Drawing records={c.records} />}
      <h3 className="mt-4 text-lg leading-snug font-semibold break-words">{c.title}</h3>
      {changes.length > 0 && <p className="mt-2 text-[15px] leading-relaxed break-words"><span className="font-semibold">What changed: </span>{changes.join(" ")}</p>}
      {c.rating !== undefined && <SeverityScale rating={c.rating} className="mt-2.5" />}
      {(c.rows.length > 0 || links.length > 0) && (
        <Disclosure label="Read the card" className="mt-3 text-sm">
          <dl className="mt-3 space-y-2.5 text-[15px] leading-relaxed">
            {c.rows.map(({ label, lines }) => <div key={label}><dt className="font-semibold">{label}</dt>{lines.map((text) => <dd key={text} className="break-words">{text}</dd>)}</div>)}
          </dl>
          {links.length > 0 && <ul className="mt-4 space-y-1">{links.map((url) => <li key={url}><a href={url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center break-all text-brand underline underline-offset-4">{url}<span className="sr-only"> (opens in a new window)</span></a></li>)}</ul>}
          {c.limit && <p className="mt-3 text-muted-foreground">{c.limit}</p>}
          <p className="mt-3 text-muted-foreground">Read from the sources on {formatMoment(c.at) ?? c.at}.</p>
          {c.about && <p><Link to="/trace" search={{ q: c.about }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Check {c.about} now</Link></p>}
        </Disclosure>
      )}
      {item.kept && <form className="mt-3 flex items-center gap-2" onSubmit={e=>{
        e.preventDefault();
        const value=new FormData(e.currentTarget).get("collection");
        if(typeof value==="string")void fileCard(item.key,value);
      }}>
        <input aria-label="Collection name" placeholder="Collection name" maxLength={50} name="collection" className="min-w-0 flex-1 rounded-lg border p-2" defaultValue={item.collection} list="sil-collections"/>
        <button type="submit" className="min-h-11 text-sm underline">Save collection</button>
      </form>}
      <div className="mt-3 flex flex-wrap items-center gap-x-4 border-t pt-1.5">
        <TakeCard card={() => c} id={item.key} name={c.title} away={cross} className="ml-auto" />
      </div>
    </li>
  );
}
