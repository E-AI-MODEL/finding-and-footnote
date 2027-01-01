import { Link } from "@tanstack/react-router";

import { storyCard } from "@/lib/sil.cards";
import type { Finding } from "@/lib/sil.schema";
import { recordsOf, STORY_LIMIT, stepTime, storyTitle, type Story } from "@/lib/sil.story";
import { Disclosure } from "./Disclosure";
import { Panel } from "./PageHero";
import { TakeCard } from "./TakeCard";

const source = (url: string, name: string) => <a href={url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-4">{name}<span className="sr-only"> (opens in a new window)</span></a>;

/** One story: what it comes down to first, then each step with its source, then what is still open. */
export function Told({ s, lead, at }: { s: Story; lead: boolean; at: string | null }) {
  return (
    <article className="border-t pt-4 first:border-t-0 first:pt-0">
      <h3 className={`leading-snug font-semibold break-words ${lead ? "text-lg" : "text-base"}`}>{s.title}</h3>
      {s.means && <p className="mt-2 text-[15px] leading-relaxed break-words">{s.means}</p>}
      {s.steps.length > 0 && (
        <ol className="mt-4 space-y-3 border-l pl-4 text-sm leading-relaxed">
          {s.steps.map((x) => (
            <li key={x.at + x.sha256 + x.text}>
              <p className="text-xs text-muted-foreground">{x.url ? source(x.url, stepTime(x.at)) : stepTime(x.at)}</p>
              <p className="mt-0.5 break-words">{x.text}</p>
            </li>
          ))}
        </ol>
      )}
      {s.places.length > 0 && (
        <div className="mt-4 text-sm leading-relaxed">
          <h4 className="font-semibold">In other sources</h4>
          <ul className="mt-1 space-y-1">{s.places.map((p) => <li key={p.publisher + p.observation} className="break-words"><span className="font-medium">{p.publisher}: </span>{p.text}</li>)}</ul>
        </div>
      )}
      {(s.open.length > 0 || s.checked.length > 0) && (
        <Disclosure label="What was checked, and what is still open" className="mt-3 text-sm">
          <ul className="list-disc space-y-1 pl-5 leading-relaxed">{s.checked.map((x) => <li key={x}>{x}</li>)}</ul>
          <dl className="mt-3 space-y-2 leading-relaxed">{s.open.map((o) => <div key={o.question}><dt className="font-medium">{o.question}</dt><dd className="text-muted-foreground">{o.how}</dd></div>)}</dl>
          <p className="mt-3 flex flex-wrap gap-x-4">{recordsOf(s).slice(0, 8).map((id) => <Link key={id} to="/trace" search={{ q: id }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Follow {id}</Link>)}</p>
        </Disclosure>
      )}
      {at && <TakeCard card={() => storyCard(s, at)} name={s.title} className="mt-1 justify-end" />}
    </article>
  );
}

/** What this run found out, in words. The two that say most stand open; the rest folds. */
export function StoryView({ finding, at }: { finding: Pick<Finding, "stories" | "fixes">; at: string | null }) {
  const all = finding.stories ?? [];
  if (all.length === 0) return null;
  const [first, second, ...rest] = all;
  return (
    <Panel id="stories" title={storyTitle(finding)}>
      <div className="space-y-5">
        {first && <Told s={first} lead at={at} />}
        {second && <Told s={second} lead={false} at={at} />}
      </div>
      {rest.length > 0 && <Disclosure label={`${rest.length} more`} className="mt-4 text-sm"><div className="space-y-5 pt-2">{rest.map((s) => <Told key={s.id} s={s} lead={false} at={at} />)}</div></Disclosure>}
      <p className="mt-4 text-xs leading-relaxed text-muted-foreground">{STORY_LIMIT}</p>
    </Panel>
  );
}
