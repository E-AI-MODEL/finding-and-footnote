import { digestCard, pickedBy } from "@/lib/sil.digest";
import type { News } from "@/lib/sil.news";
import type { Finding } from "@/lib/sil.schema";
import { effectLines } from "@/lib/sil.effect";
import { inPlain } from "@/lib/sil.words";
import { severityText } from "@/lib/sil.card";
import { formatMoment } from "@/lib/sil.format";
import { Disclosure } from "./Disclosure";
import { TakeCard } from "./TakeCard";

const SHOWN = 4;      // about one phone screen; the rest is one tap away
export const cardId = (n: News) => `news-${n.id}`;

/** Opens the card and every fold around it, and goes there. */
function goTo(id: string) {
  const card = document.getElementById(id);
  if (!card) return;
  for (let el = card.parentElement; el; el = el.parentElement) if (el instanceof HTMLDetailsElement) el.open = true;
  const own = card.querySelector<HTMLDetailsElement>(":scope > details");
  if (own) own.open = true;
  card.scrollIntoView({ block: "start" });
  card.focus({ preventScroll: true });
}

function Items({ news }: { news: News[] }) {
  return (
    <ul className="sil-digest">
      {news.map((n) => {
        const p = inPlain(n);
        return (
          <li key={n.id}>
            <h3 className="font-semibold break-words">{p.about}</h3>
            {p.what && <p className="text-sm text-muted-foreground">{p.what}</p>}
            <p>{p.text}</p>
            {n.effect && <p className="mt-1"><span className="font-medium">What can happen:</span> {effectLines(n.effect)[0]}</p>}
            <p className="mt-1"><span className="font-medium">Ask:</span> {p.ask}</p>
            <p className="mt-1 flex flex-wrap items-center gap-x-4 text-sm text-muted-foreground"><span>{severityText(n.rating)}. {p.sure}.</span><button type="button" onClick={() => goTo(cardId(n))} className="min-h-11 cursor-pointer font-medium text-foreground underline underline-offset-4">Details<span className="sr-only"> of {p.about}</span></button></p>
          </li>
        );
      })}
    </ul>
  );
}

/** The first layer of the news: every item in everyday words, to scan and to pass on. The cards below it hold the evidence. */
export function Digest({ finding, news, at }: { finding: Partial<Pick<Finding, "fixes" | "sources">>; news: News[]; at: string }) {
  return (
    <section aria-labelledby="digest" className="panel mb-6">
      <div className="panel-head"><h2 id="digest" className="text-base font-semibold">Digest</h2><p className="text-xs text-muted-foreground">{formatMoment(at.slice(0, 10))}</p></div>
      <div className="panel-body">
        <p className="mb-3 text-sm text-muted-foreground">Everything in everyday words, ready to pass on.</p>
        <Items news={news.slice(0, SHOWN)} />
        {news.length > SHOWN && <Disclosure label={`${news.length - SHOWN} more in this digest`} className="text-sm"><Items news={news.slice(SHOWN)} /></Disclosure>}
        <Disclosure label="How this news was picked" className="text-sm">
          <ul className="space-y-2 leading-relaxed">{pickedBy(finding).map((line) => <li key={line}>{line}</li>)}</ul>
        </Disclosure>
        <TakeCard card={() => digestCard(finding, at)} name="the digest" className="justify-end border-t pt-1" />
      </div>
    </section>
  );
}
