import { Link } from "@tanstack/react-router";
import { ArrowRight, ExternalLink } from "lucide-react";
import { useState } from "react";

import { RESULT } from "@/lib/sil.labels";
import type { Comparison } from "@/lib/sil.schema";
import { fieldLabel, publisherName, type Fact } from "@/lib/sil.summary";

const LONG = 160;

function FactValue({ fact }: { fact: Fact }) {
  const [open, setOpen] = useState(false);
  const long = fact.value.length > LONG;
  return (
    <dd className="min-w-0">
      <p className="text-[15px] leading-relaxed font-medium">{long && !open ? `${fact.value.slice(0, LONG)}…` : fact.value}</p>
      <p className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted-foreground">
        <a href={fact.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-6 items-center gap-1 underline underline-offset-2 hover:text-foreground">
          {fact.source}
          <ExternalLink className="size-3" aria-hidden="true" />
          <span className="sr-only"> (opent in een nieuw venster)</span>
        </a>
        {fact.differs && <span className="font-medium text-foreground">≠ Niet elke bron meldt dit zo</span>}
        {long && (
          <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="cursor-pointer font-medium underline underline-offset-2 hover:text-foreground">
            {open ? "Toon minder" : "Toon alles"}
          </button>
        )}
      </p>
    </dd>
  );
}

/** The facts first: what the sources say now, each with the source it comes from. */
export function KeyFacts({ facts, versions, id }: { facts: readonly Fact[]; versions: Comparison | null; id: string }) {
  if (facts.length === 0 && !versions) return null;
  return (
    <section aria-labelledby="kerngegevens" className="mt-5 rounded-3xl border bg-card px-4 py-1 sm:px-6">
      <h2 id="kerngegevens" className="sr-only">
        Kerngegevens
      </h2>
      <dl className="divide-y">
        {facts.map((fact) => (
          <div key={fact.key} className="grid grid-cols-1 gap-x-4 gap-y-0.5 py-3.5 sm:grid-cols-[11rem_minmax(0,1fr)]">
            <dt className="text-[13px] text-muted-foreground sm:pt-0.5 sm:text-sm">{fact.label}</dt>
            <FactValue fact={fact} />
          </div>
        ))}
        {versions && (
          <div className="grid grid-cols-1 gap-x-4 gap-y-0.5 py-3.5 sm:grid-cols-[11rem_minmax(0,1fr)]">
            <dt className="text-[13px] text-muted-foreground sm:pt-0.5 sm:text-sm">Getroffen versies</dt>
            <dd>
              <Link
                to="/onderzoek/$id"
                params={{ id }}
                search={{ tab: "vergelijkingen" }}
                hash={versions.id}
                className="inline-flex min-h-8 items-center gap-1.5 text-[15px] font-medium underline underline-offset-4"
              >
                Bekijk de versies per bron ({versions.panels.length})
                <ArrowRight className="size-4" aria-hidden="true" />
              </Link>
            </dd>
          </div>
        )}
      </dl>
    </section>
  );
}

const SHORT = 70;

function Sides({ comparison: c }: { comparison: Comparison }) {
  const [a, b] = [c.panels[0], c.panels.at(-1)];
  if (!a || !b || a === b || a.value.length > SHORT || b.value.length > SHORT) return null;
  const revision = c.kind === "revision";
  return (
    <span className="mt-1.5 grid gap-1 text-[13px] leading-relaxed">
      {[a, b].map((panel, i) => (
        <span key={`${panel.role}-${panel.publisher}`} className={revision ? "grid grid-cols-[2.5rem_minmax(0,1fr)] gap-2" : "grid"}>
          <span className="text-muted-foreground">{revision ? (i === 0 ? "Was" : "Nu") : publisherName(panel.publisher)}</span>
          <span className="font-mono break-words">{panel.value_present ? panel.value : "geen waarde"}</span>
        </span>
      ))}
    </span>
  );
}

/** The few changes and differences that matter, each opening its full comparison. */
export function Notable({ items, id, title = "Aangepast of verschillend", name = "opvallend" }: { items: readonly Comparison[]; id: string; title?: string; name?: string }) {
  const [all, setAll] = useState(false);
  if (items.length === 0) return null;
  const list = all ? items : items.slice(0, 3);
  return (
    <section aria-labelledby={name} className="mt-8">
      <h2 id={name} className="text-base font-semibold">
        {title}
      </h2>
      <ul className="mt-3 grid gap-2">
        {list.map((c) => (
          <li key={c.id}>
            <Link
              to="/onderzoek/$id"
              params={{ id }}
              search={{ tab: "vergelijkingen" }}
              hash={c.id}
              className="press grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-2xl border bg-card p-4 hover:bg-accent/50"
            >
              <span className="min-w-0">
                <span className="block text-[15px] font-medium">
                  {fieldLabel(c.field, c.field_label)} <span className="font-mono text-xs font-normal text-muted-foreground">{c.record}</span>
                </span>
                <span className="block text-[13px] text-muted-foreground">
                  <span aria-hidden="true" className="font-mono">
                    {RESULT[c.result].sign}{" "}
                  </span>
                  {RESULT[c.result].text} · {[...new Set(c.panels.map((p) => publisherName(p.publisher)))].join(" en ")}
                </span>
                <Sides comparison={c} />
              </span>
              <ArrowRight className="size-4 text-muted-foreground" aria-hidden="true" />
            </Link>
          </li>
        ))}
      </ul>
      {items.length > 3 && (
        <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className="press mt-3 h-9 cursor-pointer rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent">
          {all ? "Toon minder" : `Toon alle ${items.length}`}
        </button>
      )}
    </section>
  );
}
