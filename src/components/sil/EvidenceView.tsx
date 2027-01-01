import { AuditDetails } from "./AuditDetails";
import { ArrowDown, ArrowRight, Minus } from "lucide-react";
import { useRouterState } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";

import { ALWAYS, brief } from "@/lib/sil.brief";
import { formatMoment } from "@/lib/sil.format";
import { outcomeRows } from "@/lib/sil.outcome";
import { deferredTasks } from "@/lib/sil.groups";
import { ActionBar, type Layer } from "./ActionBar";
import { evidenceNumbers } from "@/lib/sil.report";
import type { Comparison, Finding } from "@/lib/sil.schema";
import { groupComparisons, keyFacts, timeline, versionsComparisons } from "@/lib/sil.summary";
import { ComparisonView } from "./ComparisonView";
import { scanText } from "@/lib/sil.alert";
import { CarriedView } from "./CarriedView";
import { PublicationsView } from "./PublicationsView";
import { GoldView } from "./GoldView";
import { Unusual } from "./Unusual";
import { CoverageList, Timeline } from "./Conclusion";
import { SquashSwitch } from "./controls";
import { Disclosure, DisclosureSummary } from "./Disclosure";
import { EvidenceList } from "./EvidenceList";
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

type ViewProps = { finding: Finding; evidenceRef: string | undefined; imported?: boolean; proof: boolean; back: Layer; onProof: (on: boolean) => void; onEvidence: (ref: string) => void };

/** What this run itself did: its limits, and what it put off. */
function RunDetails({ inquiry }: { inquiry: NonNullable<Finding["inquiry"]> }) {
  const tasks = deferredTasks(inquiry.deferred_tasks), aside = inquiry.set_aside ?? [];
  return (
    <div className="text-sm">
      <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {([["Drafted", inquiry.evaluated], ["Candidates", inquiry.candidates], ["Deferred by limit", inquiry.omitted_by_budget], ["Requests", `${inquiry.requests}/${inquiry.request_limit}`]] as const).map(([label, value]) => <div key={label} className="rounded-lg bg-secondary p-2.5"><dd className="font-mono text-lg font-medium tabular-nums">{value}</dd><dt className="text-xs text-muted-foreground">{label}</dt></div>)}
      </dl>
      <p className="mt-3 text-muted-foreground">Stop reason: {inquiry.stop_reason.replaceAll("_", " ")}</p>
      {aside.length > 0 && <><h3 className="mt-3 font-semibold">No question of its own</h3><ul className="mt-1 list-disc pl-5">{aside.map((x) => <li key={x.reason}>{x.count} × {x.reason}.</li>)}</ul></>}
      <Disclosure className="mt-3" label={`Deferred candidates (${inquiry.deferred.length})`}><ul className="mt-1 list-disc pl-5">{inquiry.deferred.map((i) => <li key={i.id}>{i.subject ?? "Source question"}: {i.question}</li>)}</ul></Disclosure>
      <Disclosure label={`Deferred research tasks (${tasks.length})`}><ul className="mt-1 list-disc pl-5">{tasks.map((line) => <li key={line}>{line}</li>)}</ul></Disclosure>
    </div>
  );
}

/** The fourth layer: everything that a result stands on, in parts that stay closed until they are needed. The part in the address stands open. */
export function EvidenceView({ finding, evidenceRef, imported, proof, back, onProof, onEvidence }: ViewProps) {
  const part = useRouterState({ select: (state) => state.location.hash });
  const [showAll, setShowAll] = useState(false);
  const [withEqual, setWithEqual] = useState(false);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set(part && part !== "evidence" ? [part] : []));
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
  const limits = [...finding.not_established, ...finding.open_questions.map((q) => q.text)];
  return (
    <div className="page-panels pt-4">
      <div className="panel panel-flush [&>details:last-child]:border-b-0">
        <div className="panel-head">
          <h1 className="text-base font-semibold">How we know this</h1>
          <SquashSwitch checked={proof} onChange={onProof}>
            Show hashes and commits
          </SquashSwitch>
        </div>
        <Fold id="words" title="The result in words" count={null} opened={isOpen("words")} onToggle={toggle}>
          <dl>{outcomeRows(finding).map((r) => <div key={r.label} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3 border-t py-2.5 text-[15px] leading-snug"><dt className="font-semibold">{r.label}</dt><dd className={`break-words ${r.found ? "" : "text-muted-foreground"}`}>{r.text}</dd></div>)}</dl>
          {([["What was found", summary.found], ["What you can do", summary.next], ["What is uncertain", summary.uncertain]] as const).map(([label, lines]) => lines.length > 0 && <section key={label} className="border-t py-2.5"><h2 className="text-sm font-semibold">{label}</h2><ul className="mt-1.5 space-y-2 text-[15px] leading-relaxed">{lines.map((line) => <li key={line} className="break-words">{line}</li>)}</ul></section>)}
          <p className="text-sm leading-relaxed text-muted-foreground">{ALWAYS} {state}</p>
        </Fold>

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
      {finding.chains && <Fold id="gold" title="Facts followed over the chain" count={finding.chains.length} opened={isOpen("gold")} onToggle={toggle}><GoldView finding={finding} /></Fold>}
      {finding.publications && <Fold id="publications-part" title="New in the CVE list" count={finding.publications.listed_records} opened={isOpen("publications-part")} onToggle={toggle}><PublicationsView finding={finding} /></Fold>}
      {finding.carried && <Fold id="carried-part" title="Asked again from last time" count={finding.carried.asked.length} opened={isOpen("carried-part")} onToggle={toggle}><CarriedView finding={finding} /></Fold>}
      {finding.inquiry && <Fold id="run-details" title="Details of this run" count={null} opened={isOpen("run-details")} onToggle={toggle}><RunDetails inquiry={finding.inquiry} /></Fold>}
      <AuditDetails finding={finding} imported={Boolean(imported)} />
      </div>
      <ActionBar back={back} label="Back" />
    </div>
  );
}
