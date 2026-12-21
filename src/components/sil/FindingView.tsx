import { Link } from "@tanstack/react-router";
import { AlertCircle, ArrowDown, ArrowRight, Ellipsis, Link2, Minus, RotateCw, Share2 } from "lucide-react";
import { useState } from "react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText, deliverFile } from "@/lib/sil.actions";
import { answerSentences, formatMoment, scopeQuery, verdict } from "@/lib/sil.format";
import { claimOrder, copySummary, evidenceNumbers, findingToExport, findingToMarkdown } from "@/lib/sil.report";
import { OUTCOME, RESULT, runTitle, VERDICT } from "@/lib/sil.labels";
import type { Finding } from "@/lib/sil.schema";
import { keyFacts, notable, tally, versionsComparison, vulnerabilityName } from "@/lib/sil.summary";
import { ComparisonView, RecordChip } from "./ComparisonView";
import { CoverageList, Trails, Verdict } from "./Conclusion";
import { CopyButton, GlideBar, SquashSwitch } from "./controls";
import { DeepSearch } from "./DeepSearch";
import { EvidenceList } from "./EvidenceList";
import { useStartSearch } from "./Leads";
import { KeyFacts, Notable } from "./Summary";

export const TABS = ["antwoord", "vergelijkingen", "bronnen", "bewijs"] as const;
export type Tab = (typeof TABS)[number];

const item = "h-11 rounded-xl px-3";

function Actions({ finding, id, onAgain }: { finding: Finding; id: string; onAgain: (() => void) | null }) {
  const name = `sil-verslag-${id.slice(0, 8)}`;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="press inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent">
        <Ellipsis className="size-4" aria-hidden="true" />
        Meer
        <span className="sr-only"> acties</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="min-w-72 rounded-2xl p-1.5">
        <DropdownMenuItem
          className={item}
          onSelect={() => void deliverFile(new Blob([findingToMarkdown(finding, RESULT)], { type: "text/markdown;charset=utf-8" }), `${name}.md`)}
        >
          <Share2 aria-hidden="true" />
          Deel verslag (tekst)
        </DropdownMenuItem>
        <DropdownMenuItem
          className={item}
          onSelect={() => void deliverFile(new Blob([JSON.stringify(findingToExport(finding), null, 2)], { type: "application/json" }), `${name}.json`)}
        >
          <Share2 aria-hidden="true" />
          Deel gegevens (JSON)
        </DropdownMenuItem>
        <DropdownMenuItem className="h-auto min-h-11 rounded-xl px-3 py-2" onSelect={() => void copyText(`${window.location.origin}/onderzoek/${id}`, "Link gekopieerd. Hij werkt alleen in deze browser.")}>
          <Link2 aria-hidden="true" />
          <span>
            Kopieer link
            <span className="block text-xs text-muted-foreground">Werkt alleen in deze browser</span>
          </span>
        </DropdownMenuItem>
        {onAgain && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem className={item} onSelect={onAgain}>
              <RotateCw aria-hidden="true" />
              Opnieuw controleren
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
      <h2 id="relaties" className="text-base font-semibold">
        Welke bronnen zijn vergeleken
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">Een pijl staat er alleen als de overdracht van een gegeven is onderbouwd. Hij wijst naar de vervolgpublicatie.</p>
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
                    {link.claims.length > 0 && ` (${link.claims.length} ${link.claims.length === 1 ? "gegeven" : "gegevens"})`}
                  </>
                ) : (
                  <>
                    <Minus className="size-4 text-foreground" aria-hidden="true" />
                    Vergeleken
                  </>
                )}
              </span>
            </li>
          );
        })}
      </ul>
      {unique.length > 4 && (
        <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className="press mt-3 h-9 cursor-pointer rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent">
          {all ? "Toon minder" : `Toon alle ${unique.length}`}
        </button>
      )}
    </section>
  );
}

function Comparisons({ finding, id }: { finding: Finding; id: string }) {
  const [withEqual, setWithEqual] = useState(false);
  // The comparisons that carry the answer always show, equal ones included: an equal result is a result.
  const carries = new Set(finding.conclusion?.trails ?? []);
  const main = finding.comparisons.filter((c) => carries.has(c.id) || (c.relevant && c.result !== "equal"));
  const list = main.length === 0 || withEqual ? finding.comparisons : main;
  if (finding.comparisons.length === 0) return <p className="text-muted-foreground">Er viel niets te vergelijken.</p>;
  return (
    <div>
      {main.length > 0 && main.length < finding.comparisons.length && (
        <div className="mb-3 flex flex-wrap items-center justify-between gap-x-4">
          <SquashSwitch checked={withEqual} onChange={setWithEqual}>
            Toon ook wat gelijk is of buiten je vraag valt
          </SquashSwitch>
          <p className="text-sm text-muted-foreground" role="status">
            {list.length} van {finding.comparisons.length}
          </p>
        </div>
      )}
      <div className="grid gap-3">
        {list.map((c) => (
          <ComparisonView key={c.id} comparison={c} runId={id} numbers={evidenceNumbers(finding)} />
        ))}
      </div>
    </div>
  );
}

function Answer({ finding, id, explored }: { finding: Finding; id: string; explored: readonly string[] | undefined }) {
  const search = useStartSearch();
  const found = verdict(finding.comparisons);
  const outcome = OUTCOME[finding.outcome];
  const settled = finding.outcome === "completed" || finding.outcome === "no_difference";
  const limited = finding.sources.filter((s) => s.problems.some((p) => p.status === "rate_limited")).map((s) => s.publisher);
  const again = scopeQuery(finding.scope);
  const count = finding.comparisons.length;
  const conclusion = finding.conclusion;
  const order = claimOrder(finding);
  const numbers = evidenceNumbers(finding);
  const facts = keyFacts(finding);
  const versions = versionsComparison(finding);
  // What carries the answer is shown as a trail; the rest is listed, inside the question first.
  const items = notable([...order.asked, ...order.aside]);
  const totals = tally(finding.comparisons);
  const counts = [
    totals.changed > 0 ? `Δ ${totals.changed} aangepast` : null,
    totals.different > 0 ? `≠ ${totals.different} ${totals.different === 1 ? "verschil" : "verschillen"} tussen bronnen` : null,
    totals.equal > 0 ? `= ${totals.equal} gelijk` : null,
  ].filter((part): part is string => part !== null);
  const empty = facts.length === 0 && !versions && items.length === 0;
  const title = vulnerabilityName(finding) ?? runTitle(finding.scope);
  return (
    <div>
      {conclusion ? (
        <>
          <Verdict conclusion={conclusion} title={title} />
          {limited.length > 0 && finding.final && again !== "" && (
            <button
              type="button"
              disabled={search.busy !== null}
              onClick={() => search.start(again)}
              className="press mt-4 inline-flex h-10 cursor-pointer items-center gap-2 rounded-full border border-input bg-card px-4 text-sm font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60"
            >
              <RotateCw className={`size-4 ${search.busy === again ? "animate-spin" : ""}`} aria-hidden="true" />
              Zoek over een uur opnieuw
            </button>
          )}
          <Trails items={order.trail} id={id} numbers={numbers} />
          <CoverageList coverage={finding.coverage} reach={conclusion.reach} />
        </>
      ) : (
        <>
          {!settled && (
            <div className="mb-6 grid grid-cols-[auto_minmax(0,1fr)] gap-3 rounded-2xl border border-brand/40 bg-card p-4 text-[15px] leading-relaxed">
              <AlertCircle className="mt-0.5 size-5 text-brand" aria-hidden="true" />
              <div>
                <p className="font-semibold">{limited.length > 0 ? "Niet alles is nagekeken" : outcome.title}</p>
                <p className="mt-0.5">{limited.length > 0 ? `${limited.join(" en ")} liet even geen nieuwe aanvragen toe. Je ziet wat wel is gelukt.` : outcome.text}</p>
              </div>
            </div>
          )}
          <h1 className="text-2xl leading-snug font-semibold tracking-tight text-balance sm:text-3xl">{title}</h1>
          <p className="mt-1.5 text-sm text-muted-foreground">
            {counts.length > 0 ? counts.join(" · ") : settled || !finding.final ? VERDICT[found.kind].text : outcome.title}
            {finding.scope.focus.length > 0 && ` · over ${finding.scope.focus.join(", ")}`}
          </p>
        </>
      )}
      {(facts.length > 0 || versions) && conclusion && <h2 className="mt-7 text-base font-semibold">Kerngegevens</h2>}
      <KeyFacts facts={facts} versions={versions} id={id} />
      <Notable items={items.filter((c) => c.relevant)} id={id} title={order.trail.length > 0 ? "Ook aangepast of verschillend" : "Aangepast of verschillend"} />
      <Notable items={items.filter((c) => !c.relevant)} id={id} title="Buiten je vraag" name="buiten-je-vraag" />
      {empty && !conclusion && (
        <div className="mt-4 max-w-3xl space-y-3 text-[16px] leading-relaxed">
          {answerSentences(finding.answer).map((sentence) => (
            <p key={sentence}>{sentence}</p>
          ))}
        </div>
      )}
      <div className="mt-6 flex flex-wrap items-start gap-2">
        {count > 0 && (
          <Link
            to="/onderzoek/$id"
            params={{ id }}
            search={{ tab: "vergelijkingen" }}
            resetScroll={false}
            className="press inline-flex h-12 w-full items-center justify-center gap-2 rounded-full bg-primary px-6 font-medium text-primary-foreground hover:bg-primary/90 sm:w-auto"
          >
            {count === 1 ? "Bekijk de vergelijking" : `Bekijk alle ${count} vergelijkingen`}
            <ArrowRight className="size-4" aria-hidden="true" />
          </Link>
        )}
        {finding.final && <DeepSearch finding={finding} id={id} search={search} explored={explored} />}
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-1.5">
        <CopyButton text={copySummary(finding)} label="Kopieer het antwoord met de beperking en de bronnen" done="Antwoord gekopieerd">
          Kopieer antwoord
        </CopyButton>
        <Actions finding={finding} id={id} onAgain={finding.final && again !== "" && search.busy === null ? () => search.start(again) : null} />
      </div>
      <p className="mt-3 text-sm text-muted-foreground">
        {finding.final ? "Nagekeken" : "Tussenstand"} op {formatMoment(finding.observed_at)}
      </p>
      {search.problem && (
        <p role="alert" className="mt-4 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
          {search.problem}
        </p>
      )}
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
        In totaal {finding.counts.requests} keer een bron opgevraagd.
      </p>
      <Relations finding={finding} />
    </div>
  );
}

type ViewProps = { finding: Finding; id: string; tab: Tab; evidenceRef: string | undefined; explored: readonly string[] | undefined };

export function FindingView({ finding, id, tab, evidenceRef, explored }: ViewProps) {
  const tabs: [Tab, string, number | null][] = [
    ["antwoord", "Overzicht", null],
    ["vergelijkingen", "Vergelijking", finding.comparisons.length],
    ["bronnen", "Bronnen", finding.sources.length],
    ["bewijs", "Bewijs", finding.evidence.length],
  ];
  return (
    <div className="animate-in fade-in duration-500">
      <div className="flex flex-wrap items-center gap-1.5">
        <p className="mr-1 text-xs font-semibold tracking-wide text-brand uppercase">{finding.final ? "Nagekeken in de bronnen" : "Tussenstand · nog bezig"}</p>
        {finding.scope.identifiers.map((record) => (
          <RecordChip key={record} record={record} />
        ))}
      </div>
      <nav aria-label="Resultaat" className="sticky top-0 z-30 -mx-5 mt-3 bg-background/90 px-5 py-2 backdrop-blur-md">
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
        {tab === "antwoord" && <Answer finding={finding} id={id} explored={explored} />}
        {tab === "vergelijkingen" && <Comparisons finding={finding} id={id} />}
        {tab === "bronnen" && <Sources finding={finding} />}
        {tab === "bewijs" &&
          (finding.evidence.length > 0 ? <EvidenceList evidence={finding.evidence} numbers={evidenceNumbers(finding)} selected={evidenceRef} /> : <p className="text-muted-foreground">Er is geen bewijs.</p>)}
      </div>
    </div>
  );
}
