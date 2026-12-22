import { AuditDetails } from "./AuditDetails";
import { ArrowDown, ArrowRight, Minus } from "lucide-react";
import { Link } from "@tanstack/react-router";
import { useState } from "react";

import { answerSentences, formatMoment, repeatRun } from "@/lib/sil.format";
import { OUTCOME, runTitle, sourceWarnings } from "@/lib/sil.labels";
import { copySummary, evidenceNumbers } from "@/lib/sil.report";
import type { Comparison, Finding } from "@/lib/sil.schema";
import { groupComparisons, keyFacts, timeline, versionsComparisons, vulnerabilityName } from "@/lib/sil.summary";
import { ComparisonView } from "./ComparisonView";
import { CoverageList, Timeline, Verdict, Warnings } from "./Conclusion";
import { CopyButton, SquashSwitch } from "./controls";
import { DeepSearch } from "./DeepSearch";
import { EvidenceList } from "./EvidenceList";
import { useStartSearch } from "./Leads";
import { KeyFacts } from "./Summary";
import { VersionsTable } from "./VersionsTable";

const TOP = 5;
const pair = (ref: string, value: string): [string, string] => [ref, value];
const more = "press h-9 cursor-pointer rounded-lg border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent";
const heading = "text-lg font-medium tracking-tight";

function Relations({ finding }: { finding: Finding }) {
  const [all, setAll] = useState(false);
  const byId = new Map(finding.records.map((r) => [r.id, r]));
  const directed = new Set(finding.links.filter((l) => l.directed).flatMap((l) => [`${l.from}|${l.to}`, `${l.to}|${l.from}`]));
  const unique = finding.links.filter((l) => l.directed || !directed.has(`${l.from}|${l.to}`));
  const links = all ? unique : unique.slice(0, 4);
  if (unique.length === 0) return null;
  return (
    <div>
      <h3 className="text-sm font-semibold">Source relations</h3>
      <p className="mt-0.5 text-xs text-muted-foreground">An arrow appears only for proven propagation. It points to the downstream copy.</p>
      <ul className="mt-2 grid gap-1.5">
        {links.map((link) => {
          const from = byId.get(link.from);
          const to = byId.get(link.to);
          if (!from || !to) return null;
          return (
            <li key={`${link.from}-${link.to}-${String(link.directed)}`} className="grid grid-cols-1 items-center gap-1.5 rounded-xl border bg-card p-2 text-[13px] sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] sm:gap-3">
              {[from, to].map((record, i) => (
                <a key={record.id} href={record.url} target="_blank" rel="noopener noreferrer" className={`press rounded-lg bg-secondary px-2.5 py-1.5 hover:bg-accent ${i === 1 ? "sm:col-start-3" : ""}`}>
                  <span className="font-medium">{record.publisher}</span> <span className="font-mono text-xs text-muted-foreground">{record.record}</span>
                  <span className="sr-only"> (opens in a new window)</span>
                </a>
              ))}
              <span className="row-start-2 flex items-center gap-1.5 px-1 text-xs text-muted-foreground sm:col-start-2 sm:row-start-1 sm:max-w-48 sm:flex-col sm:gap-0 sm:text-center">
                {link.directed ? (
                  <>
                    <ArrowDown className="size-3.5 text-foreground sm:hidden" aria-hidden="true" />
                    <ArrowRight className="hidden size-3.5 text-foreground sm:block" aria-hidden="true" />
                    {link.label}
                    {link.claims.length > 0 && ` (${link.claims.length} ${link.claims.length === 1 ? "field" : "fields"})`}
                  </>
                ) : (
                  <>
                    <Minus className="size-3.5 text-foreground" aria-hidden="true" />
                    Compared; propagation not proven
                  </>
                )}
              </span>
            </li>
          );
        })}
      </ul>
      {unique.length > 4 && (
        <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className={`mt-2 ${more}`}>
          {all ? "Show fewer" : `Show all ${unique.length}`}
        </button>
      )}
    </div>
  );
}

function Calls({ finding }: { finding: Finding }) {
  return (
    <div>
      <h3 className="text-sm font-semibold">API calls</h3>
      <div className="mt-2 overflow-x-auto rounded-2xl border bg-card">
        <table className="w-full text-left text-[13px]">
          <thead className="border-b text-xs text-muted-foreground">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Publisher</th>
              <th scope="col" className="px-3 py-2 font-medium">Host</th>
              <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">Retrieved</th>
              <th scope="col" className="px-3 py-2 text-right font-medium whitespace-nowrap">Failed</th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {finding.sources.map((s) => (
              <tr key={s.host}>
                <td className="px-3 py-2 font-medium">{s.publisher}</td>
                <td className="px-3 py-2 font-mono text-xs break-all text-muted-foreground">{s.host}</td>
                <td className="px-3 py-2 text-right font-mono">{s.retrieved}</td>
                <td className="px-3 py-2 text-right font-mono">{s.problems.length > 0 ? s.problems.map((p) => `${p.count} ${p.status.replaceAll("_", " ")}`).join(", ") : "0"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-1.5 text-xs text-muted-foreground">
        {finding.counts.requests} requests in total · {finding.counts.observations} recorded values
      </p>
    </div>
  );
}

type RowProps = { numbers: Map<string, string>; evidence: Map<string, Finding["evidence"][number]>; proof: boolean; onEvidence: (ref: string) => void };

function Group({ title, hint, items, row }: { title: string; hint: string; items: readonly Comparison[]; row: RowProps }) {
  if (items.length === 0) return null;
  return (
    <div className="mt-4 first:mt-3">
      <h3 className="text-sm font-semibold">
        {title} <span className="font-mono text-xs font-normal text-muted-foreground">{items.length}</span>
      </h3>
      <p className="text-xs text-muted-foreground">{hint}</p>
      <div className="mt-2 grid gap-2">
        {items.map((c) => (
          <ComparisonView key={c.id} comparison={c} {...row} />
        ))}
      </div>
    </div>
  );
}

type ViewProps = {
  finding: Finding;
  id: string;
  evidenceRef: string | undefined;
  explored: readonly string[] | undefined;
  active: boolean;
  imported?: boolean;
  proof: boolean;
  onProof: (on: boolean) => void;
  onEvidence: (ref: string) => void;
};

/** One result as one page: key facts, differences, affected versions, timeline and sources, evidence. No tabs. */
export function FindingView({ finding, id, evidenceRef, explored, active, imported, proof, onProof, onEvidence }: ViewProps) {
  const search = useStartSearch();
  const [showAll, setShowAll] = useState(false);
  const [withEqual, setWithEqual] = useState(false);
  const [ledger, setLedger] = useState(false);
  const numbers = evidenceNumbers(finding);
  const evidence = new Map(finding.evidence.map((e) => [e.ref, e]));
  // The value as shown in a comparison, per piece of evidence: long values are recorded as a digest.
  const values = new Map(finding.comparisons.flatMap((c) => c.panels.flatMap((p) => (p.evidence_ref ? [pair(p.evidence_ref, p.value)] : []))));
  const groups = groupComparisons(finding.comparisons);
  const differences = groups.discrepancies.length + groups.changes.length + groups.terminology.length;
  const versions = versionsComparisons(finding);
  const facts = keyFacts(finding);
  const times = timeline(finding);
  const conclusion = finding.conclusion;
  const title = vulnerabilityName(finding) ?? runTitle(finding.scope);
  const again = repeatRun(finding.scope);
  const warnings = finding.final ? sourceWarnings(finding) : [];
  const row: RowProps = { numbers, evidence, proof, onEvidence };
  // The first five differences in reading order; the rest behind one button.
  const limit = showAll ? differences : TOP;
  const shown = {
    discrepancies: groups.discrepancies.slice(0, limit),
    changes: groups.changes.slice(0, Math.max(0, limit - groups.discrepancies.length)),
    terminology: groups.terminology.slice(0, Math.max(0, limit - groups.discrepancies.length - groups.changes.length)),
  };
  const ledgerOpen = ledger || proof || Boolean(evidenceRef);
  const checked = finding.scope.examined_records.filter((record) => record.startsWith("CVE-")).length || finding.scope.examined_records.length;
  const capped = finding.scope.mode === "keyword" && finding.scope.matched > checked && checked > 0;
  const limits = [...finding.not_established, ...finding.open_questions.map((q) => q.text)];
  const jumps: [string, string, number | null][] = [
    ["key-facts", "Key facts", null],
    ["differences", "Differences", differences],
    ...(versions.length > 0 ? ([["versions", "Affected versions", null]] satisfies [string, string, number | null][]) : []),
    ["sources", "Timeline & sources", finding.coverage.length || finding.sources.length],
    ["evidence", "Evidence", finding.evidence.length],
  ];
  return (
    <div className="animate-in fade-in duration-500">
      <nav aria-label="Sections of this result" className="sticky top-[97px] z-30 -mx-4 border-b bg-background px-4 py-1.5 sm:-mx-5 sm:px-5">
        <ul className="no-scrollbar flex gap-1 overflow-x-auto">
          {jumps.map(([key, label, count]) => (
            <li key={key} className="shrink-0">
              <a href={`#${key}`} className="inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[13px] font-medium whitespace-nowrap text-muted-foreground hover:bg-secondary hover:text-foreground">
                {label}
                {count !== null && <span className="font-mono text-[11px] tabular-nums">({count})</span>}
              </a>
            </li>
          ))}
        </ul>
      </nav>

      <section id="key-facts" aria-labelledby="key-facts-title" className="scroll-mt-36 pt-4">
        {conclusion ? (
          <Verdict conclusion={conclusion} title={title} interim={!finding.final} />
        ) : (
          <>
            <p className="text-sm font-medium text-muted-foreground">{OUTCOME[finding.outcome].title}</p>
            <h1 className="mt-1 text-xl leading-snug font-medium tracking-tight sm:text-2xl">{title}</h1>
            <div className="mt-2 space-y-1.5 text-sm leading-relaxed">
              {answerSentences(finding.answer).map((sentence) => (
                <p key={sentence}>{sentence}</p>
              ))}
            </div>
          </>
        )}
        {finding.inquiry && finding.inquiry.inquiries.length > 0 && (
          <div className="mt-4">
            <h2 className={heading}>Open questions <span className="font-mono text-sm font-normal text-muted-foreground">{finding.inquiry.inquiries.length}</span></h2>
            <ul className="mt-2 divide-y border-y">
              {finding.inquiry.inquiries.slice(0, TOP).map((q) => (
                <li key={q.id} className="py-3 text-sm leading-relaxed break-words">{q.open_question}</li>
              ))}
            </ul>
            <Link to="/inquiry" className="mt-2 inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">Review all questions in Agent Discovery</Link>
          </div>
        )}
        <Warnings items={warnings} busy={search.busy !== null} onRetry={again && !active ? () => search.repeat(again) : null} />
        {capped && (
          <p className="mt-3 rounded-2xl border bg-card p-3 text-[13px] leading-relaxed">
            <span className="font-semibold">Query matched {finding.scope.matched} advisories.</span> Checked {checked} within the search limits. Narrow your search with a specific version or CVE ID for
            deeper analysis.
          </p>
        )}
        <h2 id="key-facts-title" className={`mt-5 ${heading}`}>
          Key facts
        </h2>
        {facts.length > 0 ? <KeyFacts facts={facts} /> : <p className="mt-1.5 text-sm text-muted-foreground">No key facts were recorded for this query.</p>}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <CopyButton text={copySummary(finding, imported)} label="Copy the answer with its limitation and sources" done="Summary copied">
            Copy summary
          </CopyButton>
          <SquashSwitch checked={proof} onChange={onProof}>
            Show audit proof <span className="text-muted-foreground">(hashes, commits, raw timestamps)</span>
          </SquashSwitch>
        </div>
        <p className="mt-1.5 text-xs text-muted-foreground">
          {imported ? "Recorded (not rechecked)" : finding.final ? (finding.integrity?.verification.state === "verified" ? "Verified" : "Recorded") : "Interim result"} on {formatMoment(finding.observed_at)}
        </p>
        {finding.final && (
          <div className="mt-3">
            <DeepSearch finding={finding} id={id} search={search} explored={explored} />
          </div>
        )}
        {search.problem && (
          <p role="alert" className="mt-3 rounded-2xl border border-brand/40 bg-card p-3 text-sm leading-relaxed">
            {search.problem}
          </p>
        )}
      </section>

      <section id="differences" aria-labelledby="differences-title" className="scroll-mt-36 pt-8">
        <h2 id="differences-title" className={heading}>
          Differences <span className="font-mono text-sm font-normal text-muted-foreground">{differences}</span>
        </h2>
        {differences === 0 && groups.other.length === 0 && <p className="mt-1.5 text-sm text-muted-foreground">{groups.equal.length > 0 ? "No differences or changes in what was checked." : "Nothing could be compared."}</p>}
        <Group title="Cross-source discrepancies" hint="Sources show different values in the versions checked; their dates may differ." items={shown.discrepancies} row={row} />
        <Group title="Version changes" hint="One source changed its own record between an earlier and a later version." items={shown.changes} row={row} />
        <Group title="Terminology differences" hint="Different words for the same level. Not a conflicting assessment." items={shown.terminology} row={row} />
        <div className="mt-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
          {differences > TOP && (
            <button type="button" onClick={() => setShowAll(!showAll)} aria-expanded={showAll} className={more}>
              {showAll ? `Show top ${TOP} only` : `Show all ${differences} differences`}
            </button>
          )}
          {groups.equal.length > 0 && (
            <SquashSwitch checked={withEqual} onChange={setWithEqual}>
              Show equal values <span className="font-mono text-xs text-muted-foreground">({groups.equal.length})</span>
            </SquashSwitch>
          )}
        </div>
        <Group title="Other comparisons" hint="Mentions or comparisons that do not establish equal values." items={groups.other.filter(c => c.kind !== "side_by_side")} row={row} />
        {withEqual && <Group title="Equal values" hint="The same value at both sources, in the versions checked." items={groups.equal} row={row} />}
      </section>

      {versions.length > 0 && (
        <section id="versions" aria-labelledby="versions-title" className="scroll-mt-36 pt-8">
          <h2 id="versions-title" className={heading}>
            Affected versions
          </h2>
          <p className="mt-0.5 mb-2 text-xs text-muted-foreground">Per source, in its own ranges. Shown side by side; not judged equal.</p>
          {versions.map((comparison) => (
            <div key={comparison.id} className="mb-3">
              {versions.length > 1 && <h3 className="mb-2 text-sm font-medium">{comparison.record}</h3>}
              <VersionsTable comparison={comparison} evidence={evidence} />
            </div>
          ))}
        </section>
      )}

      <section id="sources" aria-labelledby="sources-title" className="scroll-mt-36 pt-8">
        <h2 id="sources-title" className={heading}>
          Timeline & sources
        </h2>
        <div className="mt-3 grid gap-5">
          <Timeline entries={times} />
          <CoverageList coverage={finding.coverage} reach={conclusion?.reach ?? ""} />
          <Calls finding={finding} />
          <Relations finding={finding} />
          {limits.length > 0 && (
            <div>
              <h3 className="text-sm font-semibold">Limits of this check</h3>
              <ul className="mt-1.5 list-disc space-y-1 pl-5 text-[13px] leading-relaxed text-muted-foreground">
                {limits.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </section>

      <AuditDetails finding={finding} imported={Boolean(imported)} />
      <section id="evidence" aria-labelledby="evidence-title" className="scroll-mt-36 pt-8">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="evidence-title" className={heading}>
            Evidence ledger <span className="font-mono text-sm font-normal text-muted-foreground">{finding.evidence.length}</span>
          </h2>
          {finding.evidence.length > 0 && !proof && !evidenceRef && (
            <button type="button" onClick={() => setLedger(!ledger)} aria-expanded={ledgerOpen} className={more}>
              {ledgerOpen ? "Hide ledger" : `Show all ${finding.evidence.length} items`}
            </button>
          )}
        </div>
        <p className="mt-0.5 text-xs text-muted-foreground">Every value above carries an evidence number (E1, E2, …) with its source link, timestamps, fixed commit and SHA-256 checksum.</p>
        {finding.evidence.length === 0 && <p className="mt-2 text-sm text-muted-foreground">No evidence items.</p>}
        {ledgerOpen && finding.evidence.length > 0 && (
          <div className="mt-3">
            <EvidenceList evidence={finding.evidence} numbers={numbers} values={values} selected={evidenceRef} proof={proof} />
          </div>
        )}
      </section>
    </div>
  );
}
