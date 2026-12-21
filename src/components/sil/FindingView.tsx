import { Link } from "@tanstack/react-router";
import { ArrowDown, ArrowRight, Download, Ellipsis, Link2, Minus, RotateCw } from "lucide-react";
import { useState } from "react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText, deliverFile } from "@/lib/sil.actions";
import { findingToMarkdown, formatMoment, splitAnswer } from "@/lib/sil.format";
import { EVIDENCE_STATUS, OUTCOME, RESULT } from "@/lib/sil.labels";
import type { Finding } from "@/lib/sil.schema";
import { ComparisonView, RecordChip } from "./ComparisonView";
import { CopyButton, GlideBar, SquashSwitch } from "./controls";
import { EvidenceList } from "./EvidenceList";

export const TABS = ["antwoord", "vergelijkingen", "bronnen", "bewijs"] as const;
export type Tab = (typeof TABS)[number];

const item = "h-11 rounded-xl px-3";

function Actions({ finding, id }: { finding: Finding; id: string }) {
  const name = `sil-onderzoek-${id.slice(0, 8)}`;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="press inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent">
        <Ellipsis className="size-4" aria-hidden="true" />
        Meer
        <span className="sr-only"> acties voor dit onderzoek</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="min-w-64 rounded-2xl p-1.5">
        <DropdownMenuItem className={item} onSelect={() => void copyText(`${window.location.origin}/onderzoek/${id}`, "Link gekopieerd")}>
          <Link2 aria-hidden="true" />
          Kopieer link naar dit onderzoek
        </DropdownMenuItem>
        <DropdownMenuItem
          className={item}
          onSelect={() => void deliverFile(new Blob([findingToMarkdown(finding, RESULT)], { type: "text/markdown;charset=utf-8" }), `${name}.md`)}
        >
          <Download aria-hidden="true" />
          Bewaar als tekstverslag
        </DropdownMenuItem>
        <DropdownMenuItem
          className={item}
          onSelect={() => void deliverFile(new Blob([JSON.stringify(finding, null, 2)], { type: "application/json" }), `${name}.json`)}
        >
          <Download aria-hidden="true" />
          Bewaar alle gegevens (JSON)
        </DropdownMenuItem>
        {finding.scope.identifiers.length > 0 && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem asChild className={item}>
              <Link to="/" search={{ q: finding.scope.identifiers.join(" ") }}>
                <RotateCw aria-hidden="true" />
                Nieuwe vraag over {finding.scope.identifiers.length === 1 ? "dit record" : "deze records"}
              </Link>
            </DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function Relations({ finding }: { finding: Finding }) {
  const [all, setAll] = useState(false);
  const byId = new Map(finding.records.map((r) => [r.id, r]));
  const directed = new Set(finding.links.filter((l) => l.directed).flatMap((l) => [`${l.from}|${l.to}`, `${l.to}|${l.from}`]));
  const unique = finding.links.filter((l) => l.directed || !directed.has(`${l.from}|${l.to}`));
  const links = all ? unique : unique.slice(0, 4);
  if (unique.length === 0) return null;
  return (
    <section aria-labelledby="relaties" className="mt-10">
      <h2 id="relaties" className="font-serif text-xl font-semibold">
        Publicaties en hun relaties
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">Een pijl staat alleen waar een richting is vastgesteld. Anders zijn records alleen vergeleken.</p>
      <ul className="mt-4 grid gap-2">
        {links.map((link) => {
          const from = byId.get(link.from);
          const to = byId.get(link.to);
          if (!from || !to) return null;
          return (
            <li
              key={`${link.from}-${link.to}-${String(link.directed)}`}
              className="grid grid-cols-1 items-center gap-2 rounded-2xl border bg-card p-3 text-sm sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] sm:gap-4"
            >
              {[from, to].map((record, i) => (
                <a
                  key={record.id}
                  href={record.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={`press rounded-xl bg-secondary px-3 py-2 hover:bg-accent ${i === 1 ? "sm:col-start-3" : ""}`}
                >
                  <span className="block font-medium">{record.publisher}</span>
                  <span className="block font-mono text-xs text-muted-foreground">{record.record}</span>
                  <span className="sr-only"> (opent in een nieuw venster)</span>
                </a>
              ))}
              <span className="row-start-2 flex items-center gap-2 px-1 text-xs text-muted-foreground sm:col-start-2 sm:row-start-1 sm:max-w-44 sm:flex-col sm:gap-0.5 sm:text-center">
                {link.directed ? (
                  <>
                    <ArrowDown className="size-4 text-foreground sm:hidden" aria-hidden="true" />
                    <ArrowRight className="hidden size-4 text-foreground sm:block" aria-hidden="true" />
                    {link.label}
                  </>
                ) : (
                  <>
                    <Minus className="size-4 text-foreground" aria-hidden="true" />
                    Records vergeleken
                  </>
                )}
              </span>
            </li>
          );
        })}
      </ul>
      {unique.length > 4 && (
        <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className="press mt-3 h-9 cursor-pointer rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent">
          {all ? "Toon minder relaties" : `Toon alle ${unique.length} relaties`}
        </button>
      )}
    </section>
  );
}

function Comparisons({ finding, id }: { finding: Finding; id: string }) {
  const [withEqual, setWithEqual] = useState(false);
  const main = finding.comparisons.filter((c) => c.relevant && c.result !== "equal");
  const list = main.length === 0 || withEqual ? finding.comparisons : main;
  if (finding.comparisons.length === 0) return <p className="text-muted-foreground">Er is geen vergelijking vastgesteld.</p>;
  return (
    <div>
      {main.length > 0 && main.length < finding.comparisons.length && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-x-4">
          <SquashSwitch checked={withEqual} onChange={setWithEqual}>
            Toon ook gelijke en minder relevante waarden
          </SquashSwitch>
          <p className="text-sm text-muted-foreground" role="status">
            {list.length} van {finding.comparisons.length}
          </p>
        </div>
      )}
      <div className="grid gap-3">
        {list.map((c) => (
          <ComparisonView key={c.id} comparison={c} runId={id} />
        ))}
      </div>
    </div>
  );
}

function Answer({ finding, id }: { finding: Finding; id: string }) {
  const status = EVIDENCE_STATUS[finding.evidence_status];
  const { lead, detail } = splitAnswer(finding.answer);
  const outcome = OUTCOME[finding.outcome];
  return (
    <div>
      <h1 className="font-serif text-2xl leading-snug font-semibold sm:text-3xl">{lead}</h1>
      {detail && <p className="mt-3 max-w-3xl text-[17px] leading-relaxed">{detail}</p>}
      <div className="mt-4 flex flex-wrap gap-1.5">
        <CopyButton text={finding.answer} label="Kopieer het antwoord" done="Antwoord gekopieerd">
          Kopieer antwoord
        </CopyButton>
        <Actions finding={finding} id={id} />
      </div>
      <dl className="mt-6 grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div className="rounded-2xl bg-secondary p-4">
          <dt className="text-xs text-muted-foreground">Bewijsstatus</dt>
          <dd className="mt-1 font-medium">
            <span aria-hidden="true" className="mr-2 font-mono">
              {status.sign}
            </span>
            {status.text}
          </dd>
        </div>
        <div className="rounded-2xl bg-secondary p-4">
          <dt className="text-xs text-muted-foreground">Waargenomen op</dt>
          <dd className="mt-1 font-medium">{formatMoment(finding.observed_at)}</dd>
        </div>
      </dl>
      {outcome.text && (
        <p className="mt-4 text-sm leading-relaxed">
          <span className="font-semibold">{outcome.title}. </span>
          {outcome.text}
        </p>
      )}
      <section aria-labelledby="niet-vastgesteld" className="mt-8 rounded-3xl border border-brand/40 bg-card p-5">
        <h2 id="niet-vastgesteld" className="font-serif text-xl font-semibold">
          Niet vastgesteld
        </h2>
        <ul className="mt-3 list-disc space-y-2 pl-5 text-[15px] leading-relaxed marker:text-brand">
          {finding.not_established.map((entry) => (
            <li key={entry}>{entry}</li>
          ))}
        </ul>
      </section>
      {finding.comparisons.length > 0 && (
        <Link
          to="/onderzoek/$id"
          params={{ id }}
          search={{ tab: "vergelijkingen" }}
          resetScroll={false}
          className="press mt-6 inline-flex h-12 w-full items-center justify-center gap-2 rounded-full bg-primary px-6 font-medium text-primary-foreground hover:bg-primary/90 sm:w-auto"
        >
          Bekijk de {finding.comparisons.length === 1 ? "vergelijking" : `${finding.comparisons.length} vergelijkingen`}
          <ArrowRight className="size-4" aria-hidden="true" />
        </Link>
      )}
      <Relations finding={finding} />
    </div>
  );
}

function Sources({ finding }: { finding: Finding }) {
  return (
    <div>
      <ul className="grid gap-2">
        {finding.sources.map((s) => {
          const failed = s.problems.reduce((n, p) => n + p.count, 0);
          return (
            <li key={s.host} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-2xl border bg-card p-4">
              <span className="min-w-0">
                <span className="block font-medium">{s.publisher}</span>
                <span className="block truncate font-mono text-xs text-muted-foreground">{s.host}</span>
              </span>
              <span className="text-right text-sm">
                <span className="block font-medium">{s.retrieved} opgehaald</span>
                {failed > 0 && <span className="block text-brand">{failed} niet gelukt</span>}
              </span>
            </li>
          );
        })}
      </ul>
      <p className="mt-4 text-sm text-muted-foreground">
        {finding.counts.requests} verzoeken, {finding.counts.observations} waarnemingen vastgelegd in {finding.counts.rounds}{" "}
        {finding.counts.rounds === 1 ? "onderzoeksronde" : "onderzoeksrondes"}.
      </p>
    </div>
  );
}

export function FindingView({ finding, id, tab, evidenceRef }: { finding: Finding; id: string; tab: Tab; evidenceRef: string | undefined }) {
  const tabs: [Tab, string, number | null][] = [
    ["antwoord", "Antwoord", null],
    ["vergelijkingen", "Vergelijking", finding.comparisons.length],
    ["bronnen", "Bronnen", finding.sources.length],
    ["bewijs", "Bewijs", finding.evidence.length],
  ];
  return (
    <div className="animate-in fade-in duration-500">
      <div className="flex flex-wrap items-center gap-1.5">
        <p className="mr-1 text-xs font-semibold tracking-wide text-brand uppercase">Nieuw uitgevoerd onderzoek{finding.final ? "" : " · tussentijds"}</p>
        {finding.scope.identifiers.map((record) => (
          <RecordChip key={record} record={record} />
        ))}
      </div>
      <nav aria-label="Onderdelen van het resultaat" className="sticky top-0 z-30 -mx-5 mt-3 bg-background/90 px-5 py-2 backdrop-blur-md">
        <GlideBar activeKey={`${tab}-${finding.comparisons.length}-${finding.evidence.length}`} className="no-scrollbar flex overflow-x-auto rounded-full bg-secondary p-1">
          {tabs.map(([key, label, count]) => (
            <Link
              key={key}
              to="/onderzoek/$id"
              params={{ id }}
              search={key === "antwoord" ? {} : { tab: key }}
              replace
              resetScroll={false}
              data-glide={tab === key ? "on" : "off"}
              aria-current={tab === key ? "page" : undefined}
              className={`inline-flex h-9 shrink-0 grow items-center justify-center gap-1.5 rounded-full px-2.5 text-[13px] whitespace-nowrap sm:px-3.5 ${tab === key ? "font-semibold" : "text-muted-foreground hover:text-foreground"}`}
            >
              {label}
              {count !== null && (
                <span className="hidden font-mono text-[11px] tabular-nums opacity-70 min-[420px]:inline">
                  {count}
                  <span className="sr-only"> onderdelen</span>
                </span>
              )}
            </Link>
          ))}
        </GlideBar>
      </nav>
      <div key={tab} className="mt-5 animate-in fade-in duration-300">
        {tab !== "antwoord" && <h1 className="sr-only">{tabs.find(([key]) => key === tab)?.[1]}</h1>}
        {tab === "antwoord" && <Answer finding={finding} id={id} />}
        {tab === "vergelijkingen" && <Comparisons finding={finding} id={id} />}
        {tab === "bronnen" && <Sources finding={finding} />}
        {tab === "bewijs" &&
          (finding.evidence.length > 0 ? <EvidenceList evidence={finding.evidence} selected={evidenceRef} /> : <p className="text-muted-foreground">Er is geen bewijs vastgelegd.</p>)}
      </div>
    </div>
  );
}
