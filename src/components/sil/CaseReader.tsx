import * as Tabs from "@radix-ui/react-tabs";
import { Link } from "@tanstack/react-router";
import { ArrowUpRight } from "lucide-react";

import { Disclosure } from "@/components/sil/Disclosure";
import { pdfPage, TRACED } from "@/data/dossier";

const recordLabels = ["CISA KEV", "VulnRadar", "GitHub issues"];
const sourceLabels = [["CISA revision"], ["VulnRadar data snapshot"], ["GitHub issue 251", "GitHub issue 42"]];
const headline = ["CISA moved the deadline.", "VulnRadar showed the new date.", "Two issues still showed the old date."];
const day = (value: string) => new Date(`${value}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

/** Three records on a line. The dotted part is where the change was not seen. */
function Wire() {
  return (
    <svg viewBox="0 0 300 80" className="sil-reader-wire" role="img" aria-label="Three records compared. The first two show the new date. The third still shows the old date. Lines are comparisons, not evidence of delivery.">
      <path d="M66 39H134" className="sil-reader-line" />
      <path d="M166 39H234" className="sil-reader-line sil-reader-line-alt" />
      {[50, 150, 250].map((x, i) => <g key={x} transform={`translate(${x} 39)`} className={i === 2 ? "sil-reader-symbol sil-reader-symbol-alt" : "sil-reader-symbol"}>
        <rect x="-12" y="-16" width="24" height="32" rx="1" />
        <path d="M-7 -8H6M-7 -3H6M-7 2H2" />
        <circle cx="7" cy="10" r="2" />
      </g>)}
    </svg>
  );
}

/** The drawing on its own, for a phone: no dates and no story, and the whole drawing opens the case. */
export function CaseFigure() {
  return (
    <Link to="/how-it-works" search={{ case: TRACED.id }} className="sil-case-reader sil-case-figure" aria-label={`Open case ${TRACED.id}: one deadline, three records`}>
      <Wire />
      <span className="sil-case-figure-names">{recordLabels.map((name) => <span key={name}>{name}</span>)}</span>
    </Link>
  );
}

export function CaseReader({ full = false }: { full?: boolean }) {
  return (
    <section className="sil-case-reader" aria-label="One deadline, three records">
      <div className="sil-reader-heading">
        <p className="sil-section-tag">Case {TRACED.id}</p>
        <p className="sil-section-tag">Published research</p>
      </div>
      <Tabs.Root defaultValue="2" className="sil-reader-tabs">
        <figure className="sil-reader-figure">
          <Wire />
          <figcaption className="sr-only">Due dates for {TRACED.record} in three published records</figcaption>
        </figure>
        <Tabs.List className="sil-reader-steps" aria-label="Select a record">
          {TRACED.stages.map((stage, i) => (
            <Tabs.Trigger key={stage.name} value={String(i)} className="sil-reader-step">
              <span>{recordLabels[i]}</span>
              <time dateTime={stage.value}>{day(stage.value)}</time>
            </Tabs.Trigger>
          ))}
        </Tabs.List>
        {TRACED.stages.map((stage, i) => (
          <Tabs.Content key={stage.name} value={String(i)} className="sil-reader-detail">
            <p className="sil-section-tag">{stage.role}</p>
            <h2>{headline[i]}</h2>
            <p>{stage.told}</p>
            {full && <Disclosure label={stage.links.length > 1 ? "Show the sources" : "Show the source"} className="sil-home-disclosure sil-reader-proof">
              <ul>
                {stage.links.map(([id, url], j) => <li key={id}><a href={url} target="_blank" rel="noopener noreferrer">
                  {sourceLabels[i]?.[j] ?? id} <ArrowUpRight size={14} aria-hidden="true" />
                </a><span className="sil-section-tag">{id}</span></li>)}
              </ul>
            </Disclosure>}
          </Tabs.Content>
        ))}
      </Tabs.Root>
      {full ? <a href={pdfPage(6)} className="sil-choice-action">Read the case in the dossier <ArrowUpRight size={15} aria-hidden="true" /></a>
        : <Link to="/how-it-works" search={{ case: TRACED.id }} className="sil-choice-action">Open the case and evidence <span aria-hidden="true">→</span></Link>}
    </section>
  );
}
