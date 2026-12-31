import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { chainCard, goldCard } from "@/lib/sil.cards";
import { effectOf } from "@/lib/sil.effect";
import { goldHistory } from "@/lib/sil.engine";
import { formatMoment } from "@/lib/sil.format";
import { CHAIN_INTRO, chainOf, GOLD_INTRO, goldKind, goldText, isSilent, SILENT_INTRO, otherChains, shortGold, silentGaps, stepName, stepStatus, type Chain, type Gold } from "@/lib/sil.gold";
import type { Finding } from "@/lib/sil.schema";
import { ChainView } from "./ChainView";
import { EffectView } from "./EffectView";
import { Disclosure } from "./Disclosure";
import { Panel } from "./PageHero";
import { BringBack, PutAway } from "./PutAway";
import { Drawing } from "./RecordTrail";
import { TakeCard } from "./TakeCard";

type Shown = Pick<Finding, "gold" | "chains" | "observed_at" | "run_id"> & Partial<Pick<Finding, "effects" | "fixes" | "comparisons" | "nuggets" | "chains_omitted">>;

function Trail({ steps }: { steps: Gold["trail"] }) {
  return (
    <Disclosure label="How the engine got here" className="mt-3 text-sm">
      <ol className="mt-1 space-y-2">
        {steps.map((t) => (
          <li key={t.id}>
            <span className="font-medium">{stepName(t)}{stepName(t).endsWith("?") ? " " : ": "}</span>{t.text} <span className="text-muted-foreground">({stepStatus(t)})</span>
            <span className="block font-mono text-xs break-all text-muted-foreground">{t.id}</span>
          </li>
        ))}
      </ol>
    </Disclosure>
  );
}

/** A fact of the chain without a nugget, with the condition it misses. A silent gap also has its own seed. */
function Followed({ finding, c, before, at }: { finding: Shown; c: Chain; before: string | undefined; at: string }) {
  return (
    <li>
      {isSilent(c) && <p className="text-xs font-medium text-signal">Silently missing{before && `. Still open: seen before on this device, on ${formatMoment(before) ?? before}`}</p>}
      <p className="font-medium leading-snug break-words">{c.title}</p>
      <p className="mt-0.5 mb-3 text-xs text-muted-foreground">No golden nugget: {c.missing}</p>
      <div className="pl-2.5"><ChainView finding={finding} chain={c} /></div>
      {c.follow_up && (
        <>
          <dl className="mt-3 space-y-2 leading-relaxed">
            <div><dt className="inline font-semibold">Still open: </dt><dd className="inline">{c.follow_up.question}</dd></div>
            <div><dt className="inline font-semibold">Next step: </dt><dd className="inline">{c.follow_up.next}</dd></div>
          </dl>
          {c.follow_up.trail.length > 0 && <Trail steps={c.follow_up.trail} />}
        </>
      )}
      <TakeCard card={() => chainCard(c, at)} name={c.title} className="mt-1 justify-end" />
    </li>
  );
}

function Nugget({ finding, n, before, research }: { finding: Shown; n: Gold; before: string | undefined; research: boolean }) {
  const chain = chainOf(finding, n);
  return (
    <li className="rounded-lg border border-brand/40 p-4">
      <p className="text-xs text-muted-foreground">{goldKind(n)}{before && `. Seen before on this device, on ${formatMoment(before) ?? before}`}</p>
      <p className="mt-1 text-base leading-snug font-semibold break-words">{n.title}</p>
      {chain && <div className="mt-4 pl-2.5"><ChainView finding={finding} chain={chain} /></div>}
      <dl className="mt-4 space-y-2 text-sm leading-relaxed">
        {[["Why it matters", n.why], ["Does anyone know?", n.known], ["Another explanation", n.otherwise], ["Next step", n.next]].map(([label, value]) => (
          <div key={label}><dt className="inline font-semibold">{label}{label?.endsWith("?") ? " " : ": "}</dt><dd className="inline">{value}</dd></div>
        ))}
      </dl>
      {research && <Link to="/trace" search={{ q: n.record }} className="mt-3 inline-flex min-h-10 items-center font-medium text-brand underline underline-offset-4">Research {n.record}</Link>}
      <Trail steps={n.trail} />
      <TakeCard card={() => goldCard(finding, n, finding.observed_at)} id={n.id} name={n.title} className="mt-1 justify-end border-t pt-1" />
    </li>
  );
}

/** Every fact that was followed without becoming a nugget, folded. A silent gap opens it. */
export function OtherFacts({ finding, before, label, className }: { finding: Shown; before: Record<string, string> | undefined; label: string; className?: string }) {
  const rest = otherChains(finding);
  const silent = silentGaps(finding);
  if (rest.length === 0) return null;
  return (
    <Disclosure label={`${label} (${rest.length})`} open={silent.length > 0 || undefined} className={className ?? "mt-4 text-sm"}>
      {finding.chains_omitted && <p className="mt-1 text-muted-foreground">The display limit left out {finding.chains_omitted} further chains.</p>}
      {rest.length > silent.length && <p className="mt-1 text-muted-foreground">{CHAIN_INTRO}</p>}
      {silent.length > 0 && <p className="mt-2 text-muted-foreground">{SILENT_INTRO}</p>}
      <ul className="mt-3 space-y-5">
        {rest.map((c) => <Followed finding={finding} key={c.id} c={c} before={before?.[c.id]} at={finding.observed_at} />)}
      </ul>
    </Disclosure>
  );
}

export const useGoldHistory = (finding: Shown) => useQuery({ queryKey: ["gold-history", finding.run_id], queryFn: () => goldHistory(finding.observed_at), enabled: (finding.gold ?? []).length > 0 || silentGaps(finding).length > 0 }).data;

/** One nugget as a card: who has it and who does not, what that means and what to do. How it travelled and how we know is one tap away. */
export function GoldCard({ finding, n, before, place = null }: { finding: Shown; n: Gold; before: string | undefined; place?: "page" | "away" | null }) {
  const chain = chainOf(finding, n);
  const { title, text, records } = shortGold(n, chain);
  const effect = effectOf(finding, n.record);
  return (
    <li tabIndex={-1} className="sil-case-reader sil-news-card outline-hidden">
      <div className="sil-reader-heading"><p className="sil-section-tag">Golden nugget{before && " · Seen before"}</p><div className="flex shrink-0 items-center gap-2"><p className="sil-section-tag">{n.record}</p>{place === "page" && <PutAway card={() => goldCard(finding, n, finding.observed_at)} id={n.id} name={n.title} />}</div></div>
      {records.length > 1 && <Drawing records={records} />}
      <h3 className="mt-4 text-lg leading-snug font-semibold break-words">{title}</h3>
      <p className="mt-2 text-[15px] leading-relaxed break-words">{text}</p>
      {effect && <EffectView effect={effect} className="mt-3" />}
      <p className="mt-2 text-[15px] leading-relaxed"><span className="font-semibold">Next step: </span>{n.next}</p>
      <Disclosure label="How it travelled, and how we know" className="mt-3 text-sm">
        {chain && <div className="mt-2 pl-2.5"><ChainView finding={finding} chain={chain} /></div>}
        <dl className="mt-4 space-y-2 leading-relaxed">
          {[["Why it matters", n.why], ["Does anyone know?", n.known], ["Another explanation", n.otherwise]].map(([label, value]) => (
            <div key={label}><dt className="inline font-semibold">{label}{label?.endsWith("?") ? " " : ": "}</dt><dd className="inline">{value}</dd></div>
          ))}
        </dl>
        <Trail steps={n.trail} />
        <p className="mt-3"><Link to="/trace" search={{ q: n.record }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Follow {n.record}</Link></p>
      </Disclosure>
      <div className="mt-3 flex flex-wrap items-center gap-x-4 border-t pt-1.5">{place === "away" && <BringBack id={n.id} name={n.title} />}<TakeCard card={() => goldCard(finding, n, finding.observed_at)} id={n.id} name={n.title} className="ml-auto" /></div>
    </li>
  );
}

/** What stands out over the chain, and below it every other fact that was followed. */
export function GoldView({ finding, research = false }: { finding: Shown; research?: boolean }) {
  const rows = finding.gold ?? [];
  const history = useGoldHistory(finding);
  if (!finding.chains) return null;
  return (
    <Panel id="gold" title="Golden nuggets" aside={rows.length > 0 ? `${rows.length} found` : "None in this run"}>
      <p className="text-sm leading-relaxed text-muted-foreground">{goldText(finding) ?? GOLD_INTRO}</p>
      {rows.length > 0 && <ul className="mt-4 space-y-4">{rows.map((n) => <Nugget key={n.id} finding={finding} n={n} before={history?.[n.id]} research={research} />)}</ul>}
      <OtherFacts finding={finding} before={history} label={`${rows.length > 0 ? "Other facts" : "Facts"} followed over the chain`} />
    </Panel>
  );
}
