import { useState } from "react";

import { formatMoment } from "@/lib/sil.format";
import type { Finding } from "@/lib/sil.schema";
import { ComparisonView } from "./ComparisonView";

const STATUS: Record<Finding["evidence_status"], { text: string; sign: string }> = {
  difference_observed: { text: "Verschil waargenomen in de onderzochte records", sign: "≠" },
  change_observed: { text: "Wijziging waargenomen bij de bron", sign: "Δ" },
  equal_in_examined_records: { text: "Geen verschil in de onderzochte records en velden", sign: "=" },
  not_directly_comparable: { text: "Naast elkaar gezet, niet rechtstreeks vergelijkbaar", sign: "≈" },
  none: { text: "Geen vergelijking vastgesteld", sign: "–" },
};

export const OUTCOME: Record<string, { title: string; text: string }> = {
  in_progress: { title: "Tussentijds resultaat", text: "Het onderzoek loopt nog. Dit zijn de vergelijkingen die al zijn gecontroleerd." },
  completed: { title: "Onderzoek afgerond", text: "" },
  partial: { title: "Onderzoek gedeeltelijk afgerond", text: "Niet alle bronnen of stappen konden binnen de grenzen worden onderzocht." },
  no_sources: { title: "Geen relevante bronnen gevonden", text: "Dat er niets is gevonden, betekent niet dat er geen informatieverlies bestaat." },
  no_difference: { title: "Geen verschil waargenomen", text: "Dit geldt alleen voor de onderzochte records en velden." },
  insufficient_evidence: { title: "Onvoldoende bewijs", text: "Uit de opgehaalde records kon geen onderbouwde vergelijking worden opgebouwd." },
  source_unavailable: { title: "Bron niet beschikbaar", text: "De bronnen waren niet bereikbaar. Er is geen eerder voorbeeld in de plaats getoond." },
  rate_limited: { title: "Limiet van de bron bereikt", text: "De bronnen weigerden de verzoeken wegens een limiet. Probeer het later opnieuw." },
  timeout: { title: "Tijdslimiet bereikt", text: "De beschikbare onderzoekstijd is verstreken. Hieronder staat wat tot dat moment is vastgesteld." },
  cancelled: { title: "Onderzoek gestopt", text: "Je hebt het onderzoek gestopt. Hieronder staat wat tot dat moment is vastgesteld." },
  backend_error: { title: "Onderzoeksdienst niet beschikbaar", text: "Het onderzoek is afgebroken door een storing. Er is geen resultaat en er is geen eerder voorbeeld in de plaats getoond." },
};

function Relations({ finding }: { finding: Finding }) {
  const [all, setAll] = useState(false);
  const byId = new Map(finding.records.map((r) => [r.id, r]));
  const directed = new Set(finding.links.filter((l) => l.directed).flatMap((l) => [`${l.from}|${l.to}`, `${l.to}|${l.from}`]));
  const unique = finding.links.filter((l) => l.directed || !directed.has(`${l.from}|${l.to}`));
  const links = all ? unique : unique.slice(0, 6);
  if (unique.length === 0) return null;
  return (
    <section aria-labelledby="relaties" className="mt-12">
      <h2 id="relaties" className="font-serif text-2xl font-semibold">
        Publicaties en hun relaties
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">
        Een pijl staat alleen waar een richting is vastgesteld. Een streep betekent dat records zijn vergeleken.
      </p>
      <ul className="mt-5 space-y-3">
        {links.map((link) => {
          const from = byId.get(link.from);
          const to = byId.get(link.to);
          if (!from || !to) return null;
          return (
            <li key={`${link.from}-${link.to}-${String(link.directed)}`} className="grid grid-cols-1 items-center gap-2 text-sm sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
              <span className="border px-3 py-2">
                {from.publisher} <span className="font-mono text-xs text-muted-foreground">{from.record}</span>
              </span>
              <span className="flex items-center gap-2 text-xs text-muted-foreground sm:flex-col sm:gap-0 sm:px-2 sm:text-center">
                <span aria-hidden="true" className="font-mono text-base text-foreground">
                  {link.directed ? "──▶" : "───"}
                </span>
                <span className="max-w-48">{link.directed ? link.label : "Records vergeleken"}</span>
              </span>
              <span className="border px-3 py-2">
                {to.publisher} <span className="font-mono text-xs text-muted-foreground">{to.record}</span>
              </span>
            </li>
          );
        })}
      </ul>
      {unique.length > 6 && (
        <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className="mt-4 cursor-pointer text-sm underline underline-offset-2">
          {all ? "Toon minder relaties" : `Toon alle ${unique.length} relaties`}
        </button>
      )}
    </section>
  );
}

export function FindingView({ finding }: { finding: Finding }) {
  const [showEqual, setShowEqual] = useState(false);
  const status = STATUS[finding.evidence_status];
  const cut = finding.answer.search(/[.?!]”? (?=[A-ZÀ-Ý])/);
  const lead = cut > 0 ? finding.answer.slice(0, finding.answer.indexOf(" ", cut)) : finding.answer;
  const detail = cut > 0 ? finding.answer.slice(lead.length + 1) : "";
  const outcome = OUTCOME[finding.outcome];
  const main = finding.comparisons.filter((c) => c.relevant && c.result !== "equal");
  const rest = finding.comparisons.filter((c) => !(c.relevant && c.result !== "equal"));
  const first = main.length > 0 ? main : rest.slice(0, 3);
  const more = main.length > 0 ? rest : rest.slice(3);
  return (
    <div>
      <section aria-labelledby="antwoord">
        <p className="text-xs font-semibold uppercase tracking-wider text-accent">
          Nieuw uitgevoerd onderzoek{finding.final ? "" : " · tussentijds"}
        </p>
        <h1 id="antwoord" className="mt-3 font-serif text-2xl font-semibold leading-snug sm:text-3xl">
          {lead}
        </h1>
        {detail && <p className="mt-4 max-w-3xl text-lg leading-relaxed">{detail}</p>}
        <dl className="mt-6 grid grid-cols-1 gap-x-10 gap-y-3 border-y py-4 text-sm sm:grid-cols-2">
          <div>
            <dt className="text-muted-foreground">Bewijsstatus</dt>
            <dd className="mt-0.5 font-medium">
              <span aria-hidden="true" className="mr-2 font-mono">
                {status.sign}
              </span>
              {status.text}
            </dd>
          </div>
          <div>
            <dt className="text-muted-foreground">Waargenomen op</dt>
            <dd className="mt-0.5 font-medium">{formatMoment(finding.observed_at)}</dd>
          </div>
        </dl>
        {outcome && outcome.text && (
          <p className="mt-4 text-sm">
            <span className="font-medium">{outcome.title}. </span>
            {outcome.text}
          </p>
        )}
      </section>

      <Relations finding={finding} />

      {first.length > 0 && (
        <section aria-labelledby="vergelijkingen" className="mt-12">
          <h2 id="vergelijkingen" className="font-serif text-2xl font-semibold">
            Vergelijking
          </h2>
          {first.map((c) => (
            <ComparisonView key={c.id} comparison={c} />
          ))}
          {more.length > 0 && (
            <div className="mt-6">
              <button type="button" onClick={() => setShowEqual(!showEqual)} aria-expanded={showEqual} className="cursor-pointer underline underline-offset-4">
                {showEqual ? "Verberg de overige vergelijkingen" : `Toon de ${more.length} overige vergelijkingen, waaronder gelijke waarden`}
              </button>
              {showEqual && more.map((c) => <ComparisonView key={c.id} comparison={c} />)}
            </div>
          )}
        </section>
      )}

      <section aria-labelledby="niet-vastgesteld" className="mt-12 border-l-2 border-accent pl-5">
        <h2 id="niet-vastgesteld" className="font-serif text-2xl font-semibold">
          Niet vastgesteld
        </h2>
        <ul className="mt-4 space-y-2">
          {finding.not_established.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>

      <section aria-labelledby="bronnen" className="mt-12">
        <h2 id="bronnen" className="font-serif text-2xl font-semibold">
          Geraadpleegde bronnen
        </h2>
        <ul className="mt-4 divide-y border-y text-sm">
          {finding.sources.map((s) => (
            <li key={s.host} className="grid grid-cols-[minmax(0,1fr)_auto] gap-3 py-2">
              <span>
                {s.publisher} <span className="font-mono text-xs text-muted-foreground">{s.host}</span>
              </span>
              <span className="text-muted-foreground">
                {s.retrieved} opgehaald
                {s.problems.length > 0 && `, ${s.problems.reduce((n, p) => n + p.count, 0)} niet gelukt`}
              </span>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs text-muted-foreground">
          {finding.counts.observations} waarnemingen vastgelegd in {finding.counts.rounds} onderzoeksronde(s).
        </p>
      </section>

      {finding.evidence.length > 0 && (
        <details className="mt-12 border-y py-4">
          <summary className="cursor-pointer font-serif text-xl font-semibold">Bekijk bewijs</summary>
          <p className="mt-3 text-sm text-muted-foreground">
            Elke getoonde waarde verwijst naar een vastgelegde waarneming en naar de oorspronkelijke bytes van de bron,
            herkenbaar aan hun SHA-256.
          </p>
          <ul className="mt-4 space-y-6">
            {finding.evidence.map((e) => (
              <li key={e.ref} className="text-sm">
                <p className="font-medium">
                  {e.publisher} · {e.field_label} · <span className="font-mono">{e.record}</span>
                </p>
                {e.fragment && (
                  <blockquote className="mt-2 border-l-2 pl-3 font-mono text-xs leading-relaxed text-muted-foreground">
                    …{e.fragment}…
                  </blockquote>
                )}
                <dl className="mt-2 space-y-0.5 text-xs text-muted-foreground">
                  <div>
                    <dt className="inline">Vastgelegde waarde: </dt>
                    <dd className="inline font-mono">{e.recorded_value}</dd>
                  </div>
                  <div>
                    <dt className="inline">Versie van: </dt>
                    <dd className="inline">{formatMoment(e.version_at) ?? "niet bekend"}</dd>
                  </div>
                  <div>
                    <dt className="inline">Opgehaald op: </dt>
                    <dd className="inline">{formatMoment(e.retrieved_at) ?? "niet bekend"}</dd>
                  </div>
                  {e.commit && (
                    <div>
                      <dt className="inline">Revisie: </dt>
                      <dd className="inline font-mono">{e.commit}</dd>
                    </div>
                  )}
                  {e.sha256 && (
                    <div>
                      <dt className="inline">SHA-256 van de bronbytes: </dt>
                      <dd className="inline font-mono">{e.sha256}</dd>
                    </div>
                  )}
                </dl>
                <a href={e.source_url} target="_blank" rel="noopener noreferrer" className="mt-1 inline-block text-xs underline underline-offset-2">
                  Exacte bronverwijzing voor {e.field_label.toLowerCase()} bij {e.publisher}
                </a>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
