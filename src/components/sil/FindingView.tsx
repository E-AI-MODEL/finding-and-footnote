import { AuditDetails } from "./AuditDetails";
import { ArrowDown, ArrowRight, Minus } from "lucide-react";
import { Link } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";

import { brief } from "@/lib/sil.brief";
import { formatMoment, repeatRun } from "@/lib/sil.format";
import { runTitle, sourceWarnings } from "@/lib/sil.labels";
import { copySummary, evidenceNumbers } from "@/lib/sil.report";
import type { Comparison, Finding } from "@/lib/sil.schema";
import { groupComparisons, keyFacts, timeline, versionsComparisons, vulnerabilityName } from "@/lib/sil.summary";
import { ComparisonView } from "./ComparisonView";
import { isBareAddress, placeText, scanText } from "@/lib/sil.alert";
import { HighAlert } from "./HighAlert";
import { NuggetBody } from "./NuggetBody";
import { Panel } from "./PageHero";
import { BriefView } from "./BriefView";
import { CoverageList, Timeline } from "./Conclusion";
import { CopyButton, SquashSwitch } from "./controls";
import { DeepSearch } from "./DeepSearch";
import { DisclosureSummary } from "./Disclosure";
import { EvidenceList } from "./EvidenceList";
import { useStartSearch } from "./Leads";
import { KeyFacts } from "./Summary";
import { VersionsTable } from "./VersionsTable";

const TOP = 5;
const pair = (ref: string, value: string): [string, string] => [ref, value];
const more = "press h-9 cursor-pointer rounded-lg border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent";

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

type FoldProps = { id: string; title: string; count: number | null; opened: boolean; onToggle: (id: string, on: boolean) => void; children: ReactNode };

/** One part of the evidence, closed until someone wants it. */
function Fold({ id, title, count, opened, onToggle, children }: FoldProps) {
  return (
    <details id={id} open={opened} onToggle={(event) => { if (event.currentTarget.open !== opened) onToggle(id, event.currentTarget.open); }} className="scroll-mt-28 border-b min-w-0">
      <DisclosureSummary className="min-h-13 !rounded-none !px-4 sm:!px-5">
        {title} {count !== null && <span className="ml-1 font-mono text-xs font-normal text-muted-foreground">{count}</span>}
      </DisclosureSummary>
      <div className="min-w-0 border-t bg-background px-3 py-4 sm:px-5">{children}</div>
    </details>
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

/** One result as one page: the summary first, and the evidence below it in parts that stay closed until they are needed. */
export function FindingView({ finding, id, evidenceRef, explored, active, imported, proof, onProof, onEvidence }: ViewProps) {
  const search = useStartSearch();
  const [showAll, setShowAll] = useState(false);
  const [withEqual, setWithEqual] = useState(false);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  // Asking for the proof, or for one piece of evidence, opens the parts that hold it.
  const isOpen = (key: string) => open.has(key) || (key === "evidence" && Boolean(evidenceRef)) || (proof && (key === "evidence" || key === "differences"));
  const toggle = (key: string, on: boolean) => setOpen((now) => new Set(on ? [...now, key] : [...now].filter((k) => k !== key)));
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
  const summary = brief(finding);
  const state = `${imported ? "Recorded, not rechecked," : finding.final ? (finding.integrity?.verification.state === "verified" ? "Checked and verified" : "Recorded") : "Interim result"} on ${formatMoment(finding.observed_at) ?? finding.observed_at}. ${conclusion?.reach ?? ""}`.trim();
  const checked = finding.scope.examined_records.filter((record) => record.startsWith("CVE-")).length || finding.scope.examined_records.length;
  const capped = finding.scope.mode === "keyword" && finding.scope.matched > checked && checked > 0;
  const limits = [...finding.not_established, ...finding.open_questions.map((q) => q.text)];
  return (
    <div className="animate-in fade-in duration-500">
      <section aria-label="Summary" className="pt-5 sm:pt-7">
        <HighAlert finding={finding} className="mb-5" />
        <BriefView brief={summary} subject={title === summary.headline ? runTitle(finding.scope) : title} state={state} />
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {finding.inquiry && finding.inquiry.inquiries.length > 0 && (
            <Link to="/inquiry" className="press inline-flex min-h-10 items-center rounded-lg border border-primary bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90">
              Review {finding.inquiry.inquiries.length === 1 ? "the open question" : `${finding.inquiry.inquiries.length} open questions`}
            </Link>
          )}
          {finding.final && <DeepSearch finding={finding} id={id} search={search} explored={explored} />}
          {warnings.length > 0 && again && !active && (
            <button type="button" disabled={search.busy !== null} onClick={() => search.repeat(again)} className="press inline-flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60">
              Run again
            </button>
          )}
          <CopyButton text={copySummary(finding, imported)} label="Copy the answer with its limitation and sources" done="Summary copied" className="h-10">
            Copy summary
          </CopyButton>
        </div>
        {search.problem && (
          <p role="alert" className="mt-3 rounded-lg border border-input bg-card p-3 text-sm leading-relaxed">
            {search.problem}
          </p>
        )}
        {capped && (
          <p className="mt-3 rounded-2xl border bg-card p-3 text-[13px] leading-relaxed">
            <span className="font-semibold">Query matched {finding.scope.matched} advisories.</span> Checked {checked} within the search limits. Narrow your search with a specific version or CVE ID for
            deeper analysis.
          </p>
        )}
      </section>

      {finding.nugget_scan && !finding.nuggets && <p className="mt-6 text-sm text-muted-foreground">{scanText(finding)}</p>}
      {finding.nuggets && finding.nuggets.length > 0 && (
        <div className="mt-6">
          <Panel id="nuggets" title="Golden nuggets" aside={`${finding.nuggets.length} found`}>
            <p className="mb-4 text-sm leading-relaxed text-muted-foreground">Unusual text inside a source. A reason to look, not proof of an attack or a leak. {scanText(finding)}</p>
            <ul className="space-y-4">
              {finding.nuggets.filter((n) => !isBareAddress(n)).map((n) => (
                <li key={n.question} className="rounded-lg border border-input/70 p-4">
                  <p className="text-base leading-snug font-medium break-words">{n.question}</p>
                  <div className="mt-3"><NuggetBody nugget={n} /></div>
                  <dl className="mt-3 grid gap-2 text-sm leading-relaxed sm:grid-cols-3">
                    {[["Are we the only ones?", n.others], ["Why it matters", n.why], ["Harmless if", `${n.harmless}.`]].map(([label, value]) => (
                      <div key={label} className="tile"><dt className="font-medium">{label}</dt><dd className="mt-1 text-muted-foreground">{value}</dd></div>
                    ))}
                  </dl>
                  <p className="mt-3 text-sm leading-relaxed"><span className="font-semibold">Next step: </span>{n.next}</p>
                </li>
              ))}
            </ul>
            {finding.nuggets.some(isBareAddress) && (
              <details className="mt-4 rounded-lg border border-input/70 p-4 text-sm">
                <summary className="min-h-6 cursor-pointer font-medium">E-mail addresses in data fields ({finding.nuggets.filter(isBareAddress).length})</summary>
                <p className="mt-2 text-muted-foreground">Such as the author of a commit or the source of a record. Not searched for elsewhere.</p>
                <ul className="mt-3 space-y-2">
                  {finding.nuggets.filter(isBareAddress).map((n) => (
                    <li key={n.question} className="break-words">
                      <span className="font-mono">{n.passage.trim()}</span>
                      <ul className="text-muted-foreground">{n.places.map((p) => <li key={`${p.sha256}-${p.url}`} className="break-all">{placeText(p)}</li>)}</ul>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </Panel>
        </div>
      )}
      <div className="panel mt-6 [&>details:last-child]:border-b-0">
        <div className="panel-head">
          <h2 className="text-[15px] font-semibold">Evidence behind this</h2>
          <SquashSwitch checked={proof} onChange={onProof}>
            Show hashes and commits
          </SquashSwitch>
        </div>

        {facts.length > 0 && (
          <Fold id="key-facts" title="Key facts" count={facts.length} opened={isOpen("key-facts")} onToggle={toggle}>
            <KeyFacts facts={facts} />
          </Fold>
        )}

      <Fold id="differences" title="Differences and changes" count={differences} opened={isOpen("differences")} onToggle={toggle}>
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
      </Fold>

      {versions.length > 0 && (
        <Fold id="versions" title="Affected versions" count={null} opened={isOpen("versions")} onToggle={toggle}>
          <p className="mt-0.5 mb-2 text-xs text-muted-foreground">Per source, in its own ranges. Shown side by side; not judged equal.</p>
          {versions.map((comparison) => (
            <div key={comparison.id} className="mb-3">
              {versions.length > 1 && <h3 className="mb-2 text-sm font-medium">{comparison.record}</h3>}
              <VersionsTable comparison={comparison} evidence={evidence} />
            </div>
          ))}
        </Fold>
      )}

      <Fold id="sources" title="Sources, timeline and limits" count={finding.coverage.length || finding.sources.length} opened={isOpen("sources")} onToggle={toggle}>
        <div className="grid gap-5">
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
      </Fold>

      <Fold id="evidence" title="Evidence ledger" count={finding.evidence.length} opened={isOpen("evidence")} onToggle={toggle}>
        <p className="text-xs text-muted-foreground">Every value above carries an evidence number (E1, E2, …) with its source link, timestamps, fixed commit and SHA-256 checksum.</p>
        {finding.evidence.length === 0 ? <p className="mt-2 text-sm text-muted-foreground">No evidence items.</p> : (
          <div className="mt-3">
            <EvidenceList evidence={finding.evidence} numbers={numbers} values={values} selected={evidenceRef} proof={proof} />
          </div>
        )}
      </Fold>
      <AuditDetails finding={finding} imported={Boolean(imported)} />
      </div>
    </div>
  );
}
