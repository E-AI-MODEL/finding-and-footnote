import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";

import { goldHistory } from "@/lib/sil.engine";
import { formatMoment } from "@/lib/sil.format";
import { CHAIN_INTRO, chainOf, GOLD_INTRO, goldKind, goldText, isSilent, SILENT_INTRO, silentGaps, stepName, stepStatus, type Chain, type Gold } from "@/lib/sil.gold";
import type { Finding } from "@/lib/sil.schema";
import { ChainView } from "./ChainView";
import { Disclosure } from "./Disclosure";
import { Panel } from "./PageHero";

type Shown = Pick<Finding, "gold" | "chains" | "observed_at" | "run_id">;

function Trail({ steps }: { steps: Gold["trail"] }) {
  return (
    <Disclosure label="How the engine got here" className="mt-3 border-t pt-1 text-sm">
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

/** A product that is named in one place and missing in another: a gap with its own seed. */
function Silent({ c, before }: { c: Chain; before: string | undefined }) {
  return (
    <li className="rounded-lg border border-signal/40 p-4">
      {before && <p className="text-xs text-muted-foreground">Still open: seen before on this device, on {formatMoment(before) ?? before}</p>}
      <p className="text-base leading-snug font-semibold break-words">{c.title}</p>
      <div className="mt-4 pl-2.5"><ChainView chain={c} /></div>
      {c.follow_up && (
        <>
          <dl className="mt-4 space-y-2 text-sm leading-relaxed">
            <div><dt className="inline font-semibold">Still open: </dt><dd className="inline">{c.follow_up.question}</dd></div>
            <div><dt className="inline font-semibold">Next step: </dt><dd className="inline">{c.follow_up.next}</dd></div>
          </dl>
          {c.follow_up.trail.length > 0 && <Trail steps={c.follow_up.trail} />}
        </>
      )}
    </li>
  );
}

function Nugget({ finding, n, before, research }: { finding: Shown; n: Gold; before: string | undefined; research: boolean }) {
  const chain = chainOf(finding, n);
  return (
    <li className="rounded-lg border border-brand/40 p-4">
      <p className="text-xs text-muted-foreground">{goldKind(n)}{before && `. Seen before on this device, on ${formatMoment(before) ?? before}`}</p>
      <p className="mt-1 text-base leading-snug font-semibold break-words">{n.title}</p>
      {chain && <div className="mt-4 pl-2.5"><ChainView chain={chain} /></div>}
      <dl className="mt-4 space-y-2 text-sm leading-relaxed">
        {[["Why it matters", n.why], ["Does anyone know?", n.known], ["Another explanation", n.otherwise], ["Next step", n.next]].map(([label, value]) => (
          <div key={label}><dt className="inline font-semibold">{label}{label?.endsWith("?") ? " " : ": "}</dt><dd className="inline">{value}</dd></div>
        ))}
      </dl>
      {research && <Link to="/trace" search={{ q: n.record }} className="mt-3 inline-flex min-h-10 items-center font-medium text-brand underline underline-offset-4">Research {n.record}</Link>}
      <Trail steps={n.trail} />
    </li>
  );
}

/** What stands out over the chain, and below it every other fact that was followed. */
export function GoldView({ finding, research = false }: { finding: Shown; research?: boolean }) {
  const rows = finding.gold ?? [];
  const silent = silentGaps(finding);
  const history = useQuery({ queryKey: ["gold-history", finding.run_id], queryFn: () => goldHistory(finding.observed_at), enabled: rows.length > 0 || silent.length > 0 });
  if (!finding.chains) return null;
  const rest = finding.chains.filter((c) => c.missing !== null && !isSilent(c));
  return (
    <div className="space-y-6">
    {silent.length > 0 && (
      <Panel id="silent" title="Silently missing" aside={`${silent.length} found`}>
        <p className="text-sm leading-relaxed text-muted-foreground">{SILENT_INTRO}</p>
        <ul className="mt-4 space-y-4">{silent.map((c) => <Silent key={c.id} c={c} before={history.data?.[c.id]} />)}</ul>
      </Panel>
    )}
    <Panel id="gold" title="Golden nuggets" aside={rows.length > 0 ? `${rows.length} found` : "None in this run"}>
      <p className="text-sm leading-relaxed text-muted-foreground">{goldText(finding) ?? GOLD_INTRO}</p>
      {rows.length > 0 && <ul className="mt-4 space-y-4">{rows.map((n) => <Nugget key={n.id} finding={finding} n={n} before={history.data?.[n.id]} research={research} />)}</ul>}
      {rest.length > 0 && (
        <Disclosure label={`${rows.length > 0 ? "Other facts" : "Facts"} followed over the chain (${rest.length})`} className="mt-4 text-sm">
          <p className="mt-1 text-muted-foreground">{CHAIN_INTRO}</p>
          <ul className="mt-3 space-y-5">
            {rest.map((c) => (
              <li key={c.id}>
                <p className="font-medium leading-snug break-words">{c.title}</p>
                <p className="mt-0.5 mb-3 text-xs text-muted-foreground">No golden nugget: {c.missing}</p>
                <div className="pl-2.5"><ChainView chain={c} /></div>
              </li>
            ))}
          </ul>
        </Disclosure>
      )}
    </Panel>
    </div>
  );
}
