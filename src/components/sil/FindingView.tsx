import { AuditDetails } from "./AuditDetails";
import { ArrowDown, ArrowRight, Minus } from "lucide-react";
import { Link } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";

import { effectOf } from "@/lib/sil.effect";
import { briefCard } from "@/lib/sil.cards";
import { brief } from "@/lib/sil.brief";
import { formatMoment, repeatRun } from "@/lib/sil.format";
import { runTitle, sourceWarnings } from "@/lib/sil.labels";
import { evidenceNumbers } from "@/lib/sil.report";
import type { Comparison, Finding, ReportEngine } from "@/lib/sil.schema";
import { groupComparisons, keyFacts, timeline, versionsComparisons, vulnerabilityName } from "@/lib/sil.summary";
import { ComparisonView } from "./ComparisonView";
import { scanText } from "@/lib/sil.alert";
import { HighAlert } from "./HighAlert";
import { CarriedView } from "./CarriedView";
import { PublicationsView } from "./PublicationsView";
import { exportChoices } from "./ExportMenu";
import { GoldView } from "./GoldView";
import { WhatNow } from "./WhatNow";
import { Working } from "./Working";
import { silentGaps } from "@/lib/sil.gold";
import { onlyCve, startPoints } from "@/lib/sil.start";
import { inNews, recordsOf, untold, type Story } from "@/lib/sil.story";
import { resultTrail } from "@/lib/sil.trail";
import { ReadAt } from "./ReadAt";
import { StartHere } from "./StartHere";
import { NewsView } from "./NewsView";
import { StoryView } from "./StoryView";
import { Unusual } from "./Unusual";
import { BriefView } from "./BriefView";
import { CoverageList, Timeline } from "./Conclusion";
import { SquashSwitch } from "./controls";
import { DeepSearch } from "./DeepSearch";
import { Disclosure, DisclosureSummary } from "./Disclosure";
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

type RowProps = { at: string | null; numbers: Map<string, string>; evidence: Map<string, Finding["evidence"][number]>; proof: boolean; onEvidence: (ref: string) => void };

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
    <details id={id} open={opened} onToggle={(event) => { if (event.currentTarget.open !== opened) onToggle(id, event.currentTarget.open); }} className="sil-fold sil-fold-edge scroll-mt-28 min-w-0">
      <DisclosureSummary>
        {title} {count !== null && <span className="ml-1 font-mono text-xs font-normal text-muted-foreground">{count}</span>}
      </DisclosureSummary>
      <div className="min-w-0">{children}</div>
    </details>
  );
}

type ViewProps = {
  finding: Finding;
  id: string;
  evidenceRef: string | undefined;
  explored: readonly string[] | undefined;
  active: boolean;
  engine?: ReportEngine | null | undefined;
  imported?: boolean;
  proof: boolean;
  onProof: (on: boolean) => void;
  onEvidence: (ref: string) => void;
};

/** One result as one page: the summary first, and the evidence below it in parts that stay closed until they are needed. */
export function FindingView({ finding, id, evidenceRef, explored, active, engine, imported, proof, onProof, onEvidence }: ViewProps) {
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
  const at = finding.final ? finding.observed_at : null;      // an interim result can still change
  const row: RowProps = { at, numbers, evidence, proof, onEvidence };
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
  if (search.busy !== null) return <Working title="Getting ready" now="Starting the next check." />;
  const gold = <GoldView finding={finding} />;
  // Without a nugget or a silent gap there is nothing here to act on, so it stands below the evidence.
  const told = inNews(finding);   // what the news tells already is not told twice
  const known = (s: Story) => recordsOf(s).every((id) => told.has(id));
  const stands = (finding.gold ?? []).length > 0 || silentGaps(finding).length > 0;
  const show = (part: "gold" | "differences") => {
    if (part !== "gold") toggle(part, true);
    // The part has to be open before the page can move to it.
    requestAnimationFrame(() => document.getElementById(part)?.scrollIntoView({ block: "start" }));
  };
  // Nuggets is about the news. What else changed in the same records stays one tap away there.
  const further = (
    <>
      {(finding.stories ?? []).length > 0 && <div className="mt-6"><StoryView at={at} finding={{ fixes: finding.fixes, stories: untold(finding) }} /></div>}
      {told.size > 0 && (finding.stories ?? []).some(known) && <Disclosure label="Every version of the record, step by step" className="panel mt-6"><StoryView at={at} finding={{ stories: (finding.stories ?? []).filter((s) => told.has(s.record)) }} /></Disclosure>}
      {!active && finding.final && <div className="mt-6"><StartHere points={startPoints(finding)} cve={onlyCve(finding)} show={show} /></div>}
    </>
  );
  return (
    <div className="animate-in fade-in duration-500">
      <section aria-label="Summary" className="pt-5 sm:pt-7">
        {at && <ReadAt at={at} className="mb-3" />}
        {capped && (
          <p className="mb-4 border-l-2 border-[var(--dossier-red)] pl-3 text-[15px] leading-relaxed">
            <span className="font-semibold">This covers {checked} of {finding.scope.matched.toLocaleString("en-GB")} records about {runTitle(finding.scope)}.</span> For a full answer, look up one CVE number or a more exact product name.
          </p>
        )}
        <NewsView finding={finding} />
        <HighAlert finding={finding} className="mb-5" />
        <BriefView brief={summary} subject={title === summary.headline ? runTitle(finding.scope) : title} state={state} trail={resultTrail(finding)} effect={(finding.fixes ?? []).some((n) => n.record === onlyCve(finding)) ? null : effectOf(finding, onlyCve(finding))} quiet={summary.headline === finding.fixes?.[0]?.title} card={at ? () => briefCard(finding, summary, title === summary.headline ? runTitle(finding.scope) : title, resultTrail(finding)) : null} />
        {search.problem && (
          <p role="alert" className="mt-3 rounded-lg border border-input bg-card p-3 text-sm leading-relaxed">
            {search.problem}
          </p>
        )}
      </section>

      {finding.scope.mode === "nuggets" && told.size > 0
        ? (finding.stories ?? []).length > 0 && <Disclosure label="Other changes in the records that were read" className="panel mt-5"><div className="pt-3">{further}</div></Disclosure>
        : further}
      {!active && finding.final && (
        <WhatNow choices={exportChoices(finding, id, engine, imported)} note={imported ? "Opened from a file. Nothing was asked of the sources again." : finding.inquiry ? "This result is saved on this device." : "This result stays on this device for three days. Press Save above to keep it longer."}>
          {finding.inquiry && finding.inquiry.inquiries.length > 0 && (
            <div>
              <Link to="/inquiry" className="press inline-flex min-h-11 items-center rounded-lg action px-4 text-sm font-medium">Look into the open questions</Link>
              <p className="mt-1.5 text-sm text-muted-foreground">Three to start with. Each opens a new check with one tap.</p>
            </div>
          )}
          <DeepSearch finding={finding} id={id} search={search} explored={explored} />
          {warnings.length > 0 && again && (
            <div className="mt-3">
              <button type="button" disabled={search.busy !== null} onClick={() => search.repeat(again)} className="press inline-flex min-h-11 cursor-pointer items-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60">Run again</button>
              <p className="mt-1.5 text-sm text-muted-foreground">Some sources did not answer fully. A new run asks all of them again.</p>
            </div>
          )}
        </WhatNow>
      )}
      {stands && <div className="mt-6">{gold}</div>}
      {finding.publications && <div className="mt-6"><PublicationsView finding={finding} /></div>}
      {finding.carried && <div className="mt-6"><CarriedView finding={finding} /></div>}
      <div className="panel panel-flush mt-6 [&>details:last-child]:border-b-0">
        <div className="panel-head">
          <h2 className="text-[15px] font-semibold">Evidence behind this</h2>
          <SquashSwitch checked={proof} onChange={onProof}>
            Show hashes and commits
          </SquashSwitch>
        </div>
        <p className="border-b px-4 py-3 text-sm leading-relaxed text-muted-foreground sm:px-5">Where every statement above comes from.</p>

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

      {finding.nugget_scan && (
        <Fold id="unusual" title="Raw text finds" count={finding.nuggets?.length ?? 0} opened={isOpen("unusual")} onToggle={toggle}>
          <p className="mb-4 text-sm leading-relaxed text-muted-foreground">Text inside a source that nobody asked for, such as a key or a command. A reason to look, not proof of an attack or a leak. {scanText(finding)}</p>
          <Unusual finding={finding} />
        </Fold>
      )}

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
      {!stands && finding.chains && <Disclosure label="Golden nuggets: none in this result" className="panel mt-6">{gold}</Disclosure>}
    </div>
  );
}
