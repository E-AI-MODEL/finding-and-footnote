import { useState } from "react";

import { diffParts, formatMoment, panelLabel } from "@/lib/sil.format";
import type { Comparison, Panel } from "@/lib/sil.schema";

const RESULT: Record<Comparison["result"], { text: string; sign: string }> = {
  changed: { text: "Gewijzigd", sign: "≠" },
  different: { text: "Verschillend", sign: "≠" },
  equal: { text: "Gelijk", sign: "=" },
  earlier_value_shown: { text: "Toont de eerdere waarde", sign: "≠" },
  new_value_shown: { text: "Toont de nieuwe waarde", sign: "=" },
  both_values_shown: { text: "Toont beide waarden", sign: "±" },
  value_not_found: { text: "Waarde niet gevonden", sign: "?" },
  not_directly_comparable: { text: "Niet rechtstreeks vergelijkbaar", sign: "≈" },
};

export function ResultBadge({ result }: { result: Comparison["result"] }) {
  const r = RESULT[result];
  const strong = r.sign === "≠";
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 border px-2 py-0.5 text-xs font-medium ${strong ? "border-accent text-accent" : "border-input text-foreground"}`}
    >
      <span aria-hidden="true" className="font-mono">
        {r.sign}
      </span>
      {r.text}
    </span>
  );
}

function Value({ panel, other, mark }: { panel: Panel; other: Panel | undefined; mark: boolean }) {
  const [open, setOpen] = useState(false);
  const long = panel.value.length > 220;
  const shown = long && !open ? `${panel.value.slice(0, 220)}…` : panel.value;
  let body = <>{shown}</>;
  if (mark && other && !long && other.value.length <= 220 && panel.value_present && other.value_present) {
    const parts = diffParts(panel.value, other.value);
    if (parts.midA) {
      body = (
        <>
          {parts.head}
          <mark className="bg-accent-soft font-semibold text-foreground underline decoration-accent decoration-2 underline-offset-2">
            {parts.midA}
          </mark>
          {parts.tail}
        </>
      );
    }
  }
  return (
    <div>
      <p className={`font-mono text-sm leading-relaxed ${panel.value_present ? "" : "italic text-muted-foreground"}`}>
        {body}
      </p>
      {long && (
        <button
          type="button"
          onClick={() => setOpen(!open)}
          aria-expanded={open}
          className="mt-1 cursor-pointer text-xs underline underline-offset-2"
        >
          {open ? "Toon minder" : "Toon de volledige waarde"}
        </button>
      )}
    </div>
  );
}

function PanelView({ panel, label, other, mark }: { panel: Panel; label: string; other: Panel | undefined; mark: boolean }) {
  const dates: [string, string | null][] = [
    ["Gepubliceerd", formatMoment(panel.published_at)],
    ["Versie van", formatMoment(panel.effective_at)],
    ["Waargenomen", formatMoment(panel.observed_at)],
  ];
  return (
    <div className="min-w-0 border-t-2 border-foreground pt-3">
      <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">{label}</p>
      <p className="mt-1 font-medium">{panel.publisher}</p>
      <div className="mt-3">
        <Value panel={panel} other={other} mark={mark} />
      </div>
      <dl className="mt-4 space-y-0.5 text-xs text-muted-foreground">
        {dates.map(([name, value]) => (
          <div key={name} className="flex gap-2">
            <dt className="w-24 shrink-0">{name}</dt>
            <dd>{value ?? "niet bekend"}</dd>
          </div>
        ))}
      </dl>
      <a
        href={panel.url}
        target="_blank"
        rel="noopener noreferrer"
        className="mt-3 inline-block text-sm underline underline-offset-2 hover:text-accent"
      >
        Bron openen: {panel.publisher}
        <span className="sr-only"> (opent in een nieuw venster)</span>
      </a>
    </div>
  );
}

export function ComparisonView({ comparison: c }: { comparison: Comparison }) {
  const mark = c.result === "changed" || c.result === "different";
  const cols = c.panels.length === 2 ? "md:grid-cols-2" : c.panels.length === 3 ? "md:grid-cols-3" : "md:grid-cols-2 lg:grid-cols-4";
  return (
    <article className="border-b py-8" aria-labelledby={`${c.id}-titel`}>
      <header className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-3">
        <div className="min-w-0">
          <h3 id={`${c.id}-titel`} className="font-serif text-xl font-semibold">
            {c.field_label}
          </h3>
          <p className="mt-0.5 text-sm text-muted-foreground">
            <span className="font-mono">{c.record}</span>
            {" · "}
            {c.relation.directed ? (
              <>
                <span aria-hidden="true">→ </span>
                {c.relation.label}
              </>
            ) : (
              <>
                <span aria-hidden="true">— </span>Records vergeleken
              </>
            )}
            {c.relation.documentation && (
              <>
                {" ("}
                <a href={c.relation.documentation} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
                  documentatie van deze relatie
                </a>
                {")"}
              </>
            )}
          </p>
        </div>
        <ResultBadge result={c.result} />
      </header>
      <div className={`mt-5 grid grid-cols-1 gap-6 ${cols}`}>
        {c.panels.map((panel, i) => (
          <PanelView
            key={`${panel.role}-${panel.publisher}`}
            panel={panel}
            label={panelLabel(c.kind, panel.role, i)}
            other={c.panels.length === 2 ? c.panels[1 - i] : undefined}
            mark={mark}
          />
        ))}
      </div>
      {c.analysis?.shared_versions && (
        <p className="mt-5 text-sm">
          <span className="font-medium">Versienummers die in alle beschrijvingen voorkomen: </span>
          <span className="font-mono">{c.analysis.shared_versions.join(", ") || "geen"}</span>
        </p>
      )}
      {(c.timing || c.freshness || c.notes.length > 0) && (
        <ul className="mt-5 space-y-1 text-sm text-muted-foreground">
          {c.timing && <li>{c.timing}</li>}
          {c.freshness && <li>{c.freshness}.</li>}
          {c.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
    </article>
  );
}
