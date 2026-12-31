import { TakeCard } from "@/components/sil/TakeCard";
import { Disclosure } from "@/components/sil/Disclosure";
import { RecordTrail } from "@/components/sil/RecordTrail";
import { EffectView } from "@/components/sil/EffectView";
import type { Effect } from "@/lib/sil.effect";
import type { Card } from "@/lib/sil.card";
import type { Trail } from "@/lib/sil.trail";
import { ALWAYS, type Brief } from "@/lib/sil.brief";

const PARTS = [
  ["next", "What you can do"],
  ["found", "What was found"],
] as const;

/** The first screen of a result: the answer in one line and two short lists; what is uncertain waits one tap away. Everything below it is the evidence. */
export function BriefView({ brief, subject, state, trail, quiet = false, card = null, effect = null }: { brief: Brief; subject: string; state: string; trail: Trail | null; quiet?: boolean; card?: (() => Card) | null; effect?: Effect | null }) {
  const text = (
    <>
      <div className="[&>section:first-child]:border-t-0">
        {effect && <section className="border-t py-2.5" aria-label="What can happen"><EffectView effect={effect} /></section>}
        {PARTS.map(([key, title]) => brief[key].length > 0 && (
          <section key={key} className="border-t py-2.5" aria-label={title}>
            <h2 className="text-sm font-semibold">{title}</h2>
            <ul className="mt-1.5 space-y-2 text-[15px] leading-relaxed">
              {brief[key].map((line) => <li key={line} className="break-words">{line}</li>)}
            </ul>
          </section>
        ))}
      </div>
      <Disclosure label="What is uncertain" className="text-sm">
        <ul className="space-y-2 pb-3 leading-relaxed">{brief.uncertain.map((line) => <li key={line} className="break-words">{line}</li>)}</ul>
        <p className="pb-2 leading-relaxed text-muted-foreground">{ALWAYS} {state}</p>
      </Disclosure>
      {card && <TakeCard card={card} name={brief.headline} className="justify-end border-t pt-1" />}
    </>
  );
  // The news above says it already, so the same in words waits behind one tap.
  if (quiet) return <><h1 className="sr-only">{brief.headline}</h1><Disclosure label="The whole result in words" className="panel">{text}</Disclosure></>;
  return (
    <div className="sil-result-brief">
      <p className="sil-section-tag">{subject}</p>
      <h1 className="mt-1.5 text-2xl leading-tight font-semibold text-pretty break-words sm:text-3xl">{brief.headline}</h1>
      {trail && <div className="mt-4"><RecordTrail trail={trail} /></div>}
      <div className="panel mt-5">{text}</div>
    </div>
  );
}
