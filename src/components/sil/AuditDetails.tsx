import { Disclosure } from "./Disclosure";
import { useState } from "react";
import { toast } from "sonner";
import { deliverFile } from "@/lib/sil.actions";
import { findingToExport, reportName, sealed, verifyAuditDigest } from "@/lib/sil.report";
import type { Comparison, Evidence, Finding, ReportEngine } from "@/lib/sil.schema";

const labels = {
  temporal_loss: "Temporal loss",
  semantic_loss: "Semantic loss",
  instruction_loss: "Instruction loss",
  representation_divergence: "Representation divergence",
  delivery_gap: "Delivery gap",
};

export function ClaimLoss({ comparison }: { comparison: Comparison }) {
  const value = comparison.sil_classification;
  if (!value) return null;
  const suspected = value.suspected_loss_type;
  const label = value.loss_established && suspected ? labels[suspected] + " (representation level)" :
    suspected ? labels[suspected] + (suspected === "representation_divergence" || suspected === "delivery_gap" ? " (loss not established)" : " candidate") :
    value.observed_difference ? "Difference observed; loss not established" : null;
  return (
    <div className="flex flex-wrap gap-2 text-xs">
      {label && <span className="rounded-lg border px-2 py-1">{label}</span>}
      {value.cvss_base_comparison && <span className="rounded-lg border px-2 py-1">
        {{ same_base: "Same CVSS base metrics", different_base: "Different CVSS base metrics", not_directly_comparable: "CVSS base not directly comparable" }[value.cvss_base_comparison]}
      </span>}
    </div>
  );
}

export function FullValue({ evidence }: { evidence: Evidence | undefined }) {
  const [expanded, setExpanded] = useState(false);
  if (!evidence || evidence.value_full === undefined) return null;
  if (evidence.value_full === null) return <p className="mt-1 text-xs text-muted-foreground">Full captured value unavailable; recorded digest retained.</p>;
  if (!evidence.truncated_for_display) return null;
  return (
    <div className="mt-2">
      <button type="button" aria-expanded={expanded} className="text-xs font-medium underline underline-offset-2" onClick={() => setExpanded(!expanded)}>
        {expanded ? "Show shortened" : `Show full value (${evidence.value_len} characters)`}
      </button>
      {expanded && <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-xl border p-2 text-xs">{evidence.value_full}</pre>}
    </div>
  );
}

export function AuditDetails({ finding, imported }: { finding: Finding; imported: boolean }) {
  const audit = finding.integrity;
  const review = finding.review;
  return (
    <section className="space-y-2" aria-label="Audit integrity and review">
      {audit && !audit.complete && <p role="alert" className="rounded-xl border bg-card px-3 py-2 text-sm font-medium">{audit.omitted_by_safety_limit} comparisons omitted by safety limit; their evidence is retained.</p>}
      <Disclosure label="Audit integrity and review" className="[&>summary]:min-h-13 [&>summary]:!rounded-none [&>summary]:!px-4 sm:[&>summary]:!px-5">
      <div className="space-y-3 border-t bg-background px-4 py-4 sm:px-5">
      {!audit ? <p className="text-sm text-muted-foreground">Legacy report. Audit completeness and full-value recovery were not recorded.</p> : (
        <>
          <p className="text-sm font-medium">
            {imported ? "Recorded verification (not rechecked here)" : audit.verification.state === "verified" ?
              "Journal verified · Captures verified · Revisions recomputed · Report reproduced" : "Verification pending"}
          </p>
          <p className="text-sm">{audit.retained} of {audit.validated} validated comparisons retained · {audit.evidence_count} evidence items · {audit.rejected} rejected</p>
          {audit.full_values_unavailable > 0 && <p className="text-sm">{audit.full_values_unavailable} full values could not be recovered.</p>}
          <p className="break-all font-mono text-xs text-muted-foreground">Audit SHA-256: {audit.sha256_audit}</p>
          {audit.sha256_outcome ? <>
            <p className="break-all font-mono text-xs text-muted-foreground">Outcome SHA-256: {audit.sha256_outcome}</p>
            <p className="text-xs text-muted-foreground">The first checksum covers the values and their sources. The second covers what was concluded from them, with engine version {audit.engine_commit?.slice(0, 12)}. A checksum shows that nothing was changed afterwards, not that a conclusion is right.</p>
          </> : <p className="text-xs text-muted-foreground">This checksum covers the values and their sources. For this older result, no checksum of the conclusions was recorded.</p>}
          <p className="text-xs text-muted-foreground">Completeness describes the validated comparisons, not source coverage or independent source authenticity.</p>
        </>
      )}
      <h3 className="font-semibold">Blindspot review</h3>
      {!review || review.state === "pending" ? <p className="text-sm text-muted-foreground">Review unavailable or pending.</p> : (
        <>
          <p className="text-xs text-muted-foreground">Native engine self-review; not an independent assessment.</p>
          {review.blindspots.length === 0 && <p className="text-sm">No review items were generated.</p>}
          {review.blindspots.map((item, index) => (
            <Disclosure className="rounded-xl border px-2" key={`${item.id}-${index}`} label={`${item.record} · ${item.level.replaceAll("_", " ")}`}>
              {([["Evidence level", item.level_reasons], ["Alternative explanations", item.alternative_explanations], ["Counter-checks", item.counter_checks], ["Evidence limits", item.evidence_limits], ["Chain functions", item.chain_functions]] as const).map(([label, lines]) =>
                lines.length > 0 && <div className="mt-2 text-sm" key={label}><h4 className="font-medium">{label}</h4><ul className="list-disc pl-5">{lines.map((line, n) => <li key={n}>{line}</li>)}</ul></div>
              )}
            </Disclosure>
          ))}
          <h3 className="font-semibold">Gatekeeper decisions</h3>
          {review.gatekeeper.length ? <ul className="list-disc pl-5 text-sm">{review.gatekeeper.map((d, index) => <li key={index}>Round {d.round}: {d.gap_type.replaceAll("_", " ")} · {d.decision} ({d.gaps} gaps, {d.tasks} tasks)</li>)}</ul> : <p className="text-sm">No gatekeeper decisions recorded.</p>}
          <h3 className="font-semibold">Follow-up questions</h3>
          {review.follow_up_tasks.length ? <ul className="list-disc pl-5 text-sm">{review.follow_up_tasks.map((q, index) => <li key={index}>{q.text}</li>)}</ul> : <p className="text-sm">No follow-up questions recorded.</p>}
        </>
      )}
      {Boolean(finding.external_sources?.length) && <div className="space-y-2">
        <h3 className="font-semibold">Additional publisher checks</h3>
        <p className="text-xs text-muted-foreground">Exact CVE matches only; no data transfer or exploitation is inferred.</p>
        {finding.external_sources?.map((row, index) => <Disclosure className="rounded-xl border px-2" key={`${row.channel}-${row.record}-${index}`} label={`${row.publisher} · ${row.record} · ${row.status.replaceAll("_", " ")}`}>
          <p className="text-xs text-muted-foreground">{row.detail}</p>
          {row.panels.map(p => <div key={p.evidence_ref} className="mt-2 border-t pt-2 text-xs">
            <a href={p.url} target="_blank" rel="noopener noreferrer" className="underline">{finding.evidence.find(e => e.ref === p.evidence_ref)?.field_label ?? p.publisher}</a>
            <pre className="max-h-52 overflow-auto whitespace-pre-wrap break-all">{p.value}</pre>
            <FullValue evidence={finding.evidence.find(e => e.ref === p.evidence_ref)} />
          </div>)}
        </Disclosure>)}
      </div>}
      </div>
      </Disclosure>
    </section>
  );
}

export async function exportAudit(finding: Finding, id: string, engine?: ReportEngine | null) {
  try {
    const report = findingToExport(finding, engine);
    if (!await verifyAuditDigest(finding)) throw new Error("Audit digest mismatch");
    await deliverFile(new Blob([JSON.stringify(await sealed(report), null, 2)], { type: "application/json;charset=utf-8" }), `${reportName(finding, id)}.json`);
  } catch {
    toast.error("Audit export refused: inconsistent data or export failed.");
  }
}

export function ExportPage({ name, data, disabled = false, onExport, label = "Export page (raw JSON)", hint }: { name: string; data?: unknown; disabled?: boolean; onExport?: () => void; label?: string; hint?: string }) {
  return (
    <div className="mt-8 border-t pt-4 pb-4">
      <button type="button" disabled={disabled} className="rounded-lg border border-input bg-card px-4 py-2 text-sm font-medium disabled:opacity-50"
        onClick={() => {
          if (onExport) { onExport(); return; }
          void deliverFile(new Blob([JSON.stringify(data, null, 2)], { type: "application/json;charset=utf-8" }), `sil-explorer-${name}.json`).catch(() => toast.error("Page export failed."));
        }}>{label}</button>
      {hint && <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{hint}</p>}
    </div>
  );
}
