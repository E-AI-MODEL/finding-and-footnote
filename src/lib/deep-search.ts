import { z } from "zod";

import { followUps, openLeads, scopeQuery } from "./sil.format";
import type { Finding } from "./sil.schema";

const candidateSchema = z.strictObject({
  id: z.string().regex(/^lead-\d+$/),
  query: z.string().min(1).max(120),
  label: z.string().min(1).max(160),
  basis: z.string().min(1).max(300),
});

export const deepSearchInputSchema = z.strictObject({
  answer: z.string().max(1200),
  scope: z.strictObject({
    identifiers: z.array(z.string().max(40)).max(3),
    focus: z.array(z.string().max(40)).max(5),
    keywords: z.array(z.string().max(40)).max(3),
  }),
  candidates: z.array(candidateSchema).min(1).max(10),
});

export type DeepSearchInput = z.infer<typeof deepSearchInputSchema>;
export type DeepCandidate = DeepSearchInput["candidates"][number];

/** Existing engine leads only, minus the searches already done. The raw question is neither needed nor included. */
export function deepSearchInput(finding: Finding, explored: readonly string[] = []): DeepSearchInput | null {
  const seen = new Set([scopeQuery(finding.scope), ...explored]);
  const leads = [
    ...openLeads(finding).flatMap((lead) => (lead.query === null ? [] : [{ query: lead.query, label: lead.text, basis: lead.text }])),
    ...followUps(finding.scope).map((lead) => ({ ...lead, basis: lead.label })),
  ];
  const unique = leads.filter((lead) => {
    if (seen.has(lead.query)) return false;
    seen.add(lead.query);
    return true;
  });
  const candidates = unique.slice(0, 10).map((lead, index) => ({ ...lead, id: `lead-${index + 1}` }));
  if (candidates.length === 0) return null;
  return {
    answer: finding.answer,
    scope: {
      identifiers: finding.scope.identifiers,
      focus: finding.scope.focus,
      keywords: finding.scope.keywords,
    },
    candidates,
  };
}

export type DeeperGain = { differences: number; comparisons: number; records: string[]; evidence: number };

const DIFFERS = new Set(["changed", "different", "earlier_value_shown", "both_values_shown"]);

function comparisonKey(c: Finding["comparisons"][number]): string {
  return [c.record, c.field, c.kind, c.result, ...c.panels.map((panel) => `${panel.publisher}:${panel.value}`)].join("|");
}

function evidenceKey(e: Finding["evidence"][number]): string {
  return [e.source_url, e.locator, e.field, e.recorded_value].join("|");
}

/** What a deeper search holds that the result it started from did not. Counted from the two checked results only. */
export function deeperGain(before: Finding, after: Finding): DeeperGain {
  const hadComparisons = new Set(before.comparisons.map(comparisonKey));
  const hadEvidence = new Set(before.evidence.map(evidenceKey));
  const fresh = after.comparisons.filter((c) => !hadComparisons.has(comparisonKey(c)));
  return {
    differences: fresh.filter((c) => DIFFERS.has(c.result)).length,
    comparisons: fresh.length,
    records: after.scope.examined_records.filter((record) => !before.scope.examined_records.includes(record)),
    evidence: after.evidence.filter((e) => !hadEvidence.has(evidenceKey(e))).length,
  };
}
