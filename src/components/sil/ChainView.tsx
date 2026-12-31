import { Disclosure } from "./Disclosure";
import { BEYOND, revisionLines, relatedLines, type ChainContext, phenomenonText, stationState, type Chain } from "@/lib/sil.gold";

/** One fact over the chain, station by station. What was not seen stands there too. */
export function ChainView({ chain, finding }: { chain: Chain; finding: ChainContext }) {
  const revisions = revisionLines(finding, chain);
  const related = relatedLines(finding, chain);
  return (
    <div>
      {revisions.length > 0 && (
        <Disclosure label={`Source history (${revisions.length} changes)`} className="mb-3 text-sm">
          <ol className="my-2 space-y-1 break-words">{revisions.map((line) => <li key={line}>{line}</li>)}</ol>
          <p className="text-xs text-muted-foreground">Copies are compared against the latest change.</p>
        </Disclosure>
      )}
      <ol className="border-l-2 border-input">
        {chain.stations.map((s, i) => {
          const state = stationState(s);
          const strong = s.state === "stopped" || s.state === "third_value" || s.state === "changed" || s.state === "leaves_out";
          return (
            <li key={`${s.function}-${s.publisher}-${String(i)}`} className="relative pb-3 pl-6 text-sm last:pb-0">
              <span aria-hidden="true" className={`absolute top-0 -left-[11px] grid size-5 place-items-center rounded-full border bg-card text-xs font-semibold ${strong ? "border-signal text-signal" : "border-input"}`}>{state.sign}</span>
              <p className="leading-snug break-words"><span className="font-medium">{s.publisher}</span> <span className="text-xs text-muted-foreground">{s.function} {s.step}</span></p>
              <p className={`text-xs ${strong ? "font-semibold text-signal" : "text-muted-foreground"}`}>{state.text}</p>
              {s.state !== "not_seen" && (
                <p className="mt-0.5 break-words">
                  <span className="font-mono text-[13px]">{s.value}</span>
                  {s.url && (
                    <>{" "}<a href={s.url} target="_blank" rel="noopener noreferrer" className="text-xs whitespace-nowrap underline underline-offset-2">{s.version_at ? s.version_at.slice(0, 10) : "Source"}<span className="sr-only"> (opens the source in a new window)</span></a></>
                  )}
                </p>
              )}
            </li>
          );
        })}
      </ol>
      <ul className="mt-3 space-y-1 text-xs leading-relaxed text-muted-foreground">
        {chain.phenomena.map((p) => <li key={p}>{phenomenonText(p)}</li>)}
        <li>{BEYOND}</li>
      </ul>
      {related.length > 0 && (
        <Disclosure label={`Also recorded for ${chain.record} in this run`} className="mt-2 text-sm">
          <ul className="mt-1 space-y-1 break-words">{[...new Set(related)].map((line) => <li key={line}>{line}</li>)}</ul>
        </Disclosure>
      )}
    </div>
  );
}
