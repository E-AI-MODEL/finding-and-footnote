import { Link } from "@tanstack/react-router";
import { ArrowDown, ExternalLink, Info } from "lucide-react";

import { formatMoment, panelLabel } from "@/lib/sil.format";
import { RESULT } from "@/lib/sil.labels";
import { ANSWER_NL, COVERAGE_NL, RELATION_NL } from "@/lib/sil.report";
import type { Comparison, Conclusion, Coverage } from "@/lib/sil.schema";
import { publisherName } from "@/lib/sil.summary";

const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** The answer in one sentence, with what limits it directly beneath. */
export function Verdict({ conclusion, title }: { conclusion: Conclusion; title: string }) {
  return (
    <div>
      <p className="text-sm font-medium text-muted-foreground">{title}</p>
      <h1 className="mt-1.5 text-[22px] leading-snug font-semibold tracking-tight text-pretty sm:text-3xl">{conclusion.sentence}</h1>
      {conclusion.limit && (
        <p className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-2 text-[15px] leading-relaxed">
          <Info className="mt-1 size-4 text-brand" aria-hidden="true" />
          <span>
            <span className="font-semibold">Let op: </span>
            {conclusion.limit}
          </span>
        </p>
      )}
      <dl className="mt-4 grid gap-2 text-sm sm:grid-cols-2">
        <div className="rounded-2xl bg-secondary px-3.5 py-2.5">
          <dt className="text-xs text-muted-foreground">Uitkomst</dt>
          <dd className="mt-0.5 font-medium">{ANSWER_NL[conclusion.outcome]}</dd>
        </div>
        <div className="rounded-2xl bg-secondary px-3.5 py-2.5">
          <dt className="text-xs text-muted-foreground">Relatie tussen de bronnen</dt>
          <dd className="mt-0.5 font-medium">{RELATION_NL[conclusion.relation]}</dd>
        </div>
      </dl>
    </div>
  );
}

function TrailCard({ comparison: c, id, numbers, first }: { comparison: Comparison; id: string; numbers: Map<string, string>; first: boolean }) {
  return (
    <li className="rounded-3xl border bg-card p-4 sm:p-5">
      {!first && <p className="mb-3 text-[15px] leading-relaxed font-medium">{c.statement}</p>}
      <ol className="grid gap-2">
        {c.panels.map((panel, i) => {
          const number = panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined;
          const version = formatMoment(panel.effective_at);
          const fetched = formatMoment(panel.observed_at);
          return (
            <li key={`${panel.role}-${panel.publisher}`}>
              {i > 0 && c.relation.directed && (
                <p className="mb-2 flex items-center gap-2 pl-1 text-xs text-muted-foreground">
                  <ArrowDown className="size-4 text-foreground" aria-hidden="true" />
                  {c.kind === "revision" ? "latere versie van dezelfde melding" : "neemt over van de bron"}
                </p>
              )}
              <div className="rounded-2xl bg-background p-3.5">
                <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">{panelLabel(c.kind, panel.role, i)}</p>
                <p className="mt-0.5 text-sm font-medium">{c.kind === "mention" ? panel.publisher : publisherName(panel.publisher)}</p>
                <p className={`mt-1.5 font-mono text-[15px] leading-relaxed break-words ${panel.value_present ? "" : "text-muted-foreground italic"}`}>
                  {panel.value.length > 160 ? `${panel.value.slice(0, 160)}…` : DATE.test(panel.value) ? formatMoment(panel.value) : panel.value}
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                  {[version ? `Versie van ${version}` : "Geen versiedatum bekend", fetched ? `opgehaald ${fetched}` : null].filter(Boolean).join(" · ")}
                </p>
                <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[13px]">
                  {panel.evidence_ref && number && (
                    <Link to="/onderzoek/$id" params={{ id }} search={{ tab: "bewijs", ref: panel.evidence_ref }} className="inline-flex min-h-6 items-center font-medium underline underline-offset-2">
                      Bewijs {number}
                    </Link>
                  )}
                  <a href={panel.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-6 items-center gap-1 underline underline-offset-2">
                    Open de bron
                    <ExternalLink className="size-3" aria-hidden="true" />
                    <span className="sr-only"> (opent in een nieuw venster)</span>
                  </a>
                </p>
              </div>
            </li>
          );
        })}
      </ol>
      <p className="mt-3 text-[13px] leading-relaxed text-muted-foreground">
        <span aria-hidden="true" className="font-mono">
          {RESULT[c.result].sign}{" "}
        </span>
        {RESULT[c.result].text} ·{" "}
        {c.relation.directed ? c.relation.label : "Alleen vergeleken; dat de een het van de ander overneemt, is niet aangetoond"}
        {c.relation.directed && c.relation.documentation && (
          <>
            {" · "}
            <a href={c.relation.documentation} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
              onderbouwing van deze relatie
              <span className="sr-only"> (opent in een nieuw venster)</span>
            </a>
          </>
        )}
      </p>
      <Link to="/onderzoek/$id" params={{ id }} search={{ tab: "vergelijkingen" }} hash={c.id} className="mt-2 inline-flex min-h-8 items-center text-[13px] font-medium underline underline-offset-4">
        Volledige vergelijking
      </Link>
    </li>
  );
}

/** Where each value was found: publication, value, version date and evidence. At most three trails. */
export function Trails({ items, id, numbers }: { items: readonly Comparison[]; id: string; numbers: Map<string, string> }) {
  if (items.length === 0) return null;
  return (
    <section aria-labelledby="spoor" className="mt-7">
      <h2 id="spoor" className="text-base font-semibold">
        {items.length === 1 ? "Het spoor" : `De ${items.length} sporen`}
      </h2>
      <ul className="mt-3 grid gap-3">
        {items.map((c, i) => (
          <TrailCard key={c.id} comparison={c} id={id} numbers={numbers} first={i === 0} />
        ))}
      </ul>
    </section>
  );
}

/** What was looked at, what was not and why. A finished search has not seen every source. */
export function CoverageList({ coverage, reach }: { coverage: readonly Coverage[]; reach: string }) {
  return (
    <section aria-labelledby="dekking" className="mt-7">
      <h2 id="dekking" className="text-base font-semibold">
        Wat is bekeken
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">{reach}</p>
      {coverage.length > 0 && (
        <ul className="mt-3 divide-y rounded-2xl border bg-card px-4">
          {coverage.map((entry) => (
            <li key={entry.publisher} className="grid grid-cols-[1.25rem_minmax(0,1fr)] gap-2 py-3 text-sm">
              <span aria-hidden="true" className="font-mono">
                {COVERAGE_NL[entry.state].sign}
              </span>
              <span className="min-w-0">
                <span className="font-medium">{entry.publisher}</span>
                <span className="text-muted-foreground"> · {COVERAGE_NL[entry.state].text}</span>
                <span className="block text-[13px] leading-relaxed text-muted-foreground">{entry.detail}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
