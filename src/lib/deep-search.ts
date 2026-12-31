import { z } from "zod";

import { followUps, openLeads, scopeQuery } from "./sil.format";
import type { Finding } from "./sil.schema";

const count = z.number().int().min(0).max(2048);
const candidateSchema = z.strictObject({
  id: z.string().regex(/^lead-\d+$/),
  query: z.string().min(1).max(120),
  label: z.string().min(1).max(160),
  basis: z.string().min(1).max(300),
  context: z.strictObject({ not_seen: count, stopped: count, waiting: count, not_reached: count }).optional(),
});

export const deepSearchInputSchema = z.strictObject({
  answer: z.string().max(1200),
  remainingQueries: z.number().int().min(1).max(10).optional(),
  scope: z.strictObject({
    identifiers: z.array(z.string().max(40)).max(3),
    focus: z.array(z.string().max(40)).max(5),
    keywords: z.array(z.string().max(40)).max(3),
  }),
  candidates: z.array(candidateSchema).min(1).max(10),
});

export type DeepSearchInput = z.infer<typeof deepSearchInputSchema>;
export type DeepCandidate = DeepSearchInput["candidates"][number];

const MAX_CHAIN_QUERIES = 11;

export function deepSearchLimitReached(finding: Finding, explored: readonly string[]): boolean {
  return new Set([scopeQuery(finding.scope), ...explored]).size >= MAX_CHAIN_QUERIES;
}

/** Existing engine leads only, minus the searches already done. The raw question is neither needed nor included. */
export function deepSearchInput(finding: Finding, explored: readonly string[] = []): DeepSearchInput | null {
  const seen = new Set([scopeQuery(finding.scope), ...explored]);
  if (deepSearchLimitReached(finding, explored)) return null;
  const remainingQueries = MAX_CHAIN_QUERIES - seen.size;
  const leads = [
    ...openLeads(finding).flatMap((lead) => (lead.query === null ? [] : [{ query: lead.query, label: lead.text, basis: lead.text }])),
    ...followUps(finding.scope).map((lead) => ({ ...lead, basis: lead.label })),
  ];
  const unique = leads.filter((lead) => {
    if (seen.has(lead.query)) return false;
    seen.add(lead.query);
    return true;
  });
  const candidates = unique.slice(0, 10).map((lead, index) => {
    const ids = new Set(lead.query.match(/\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/g) ?? []);
    const stations = (finding.chains ?? []).filter((c) => ids.has(c.record)).flatMap((c) => c.stations);
    const stalled = (finding.carried?.asked ?? []).filter((a) => ids.has(a.record) && a.outcome === "not_reached");
    const context = {
      not_seen: stations.filter((s) => s.state === "not_seen").length,
      stopped: stations.filter((s) => s.state === "stopped").length,
      waiting: stations.filter((s) => s.state === "waiting").length,
      not_reached: stalled.length,
    };
    return { ...lead, id: "lead-" + (index + 1), ...(stations.length || stalled.length ? { context } : {}) };
  });
  if (candidates.length === 0) return null;
  return {
    remainingQueries,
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
  const panels = c.panels.map((p) => JSON.stringify([p.publisher, p.channel, p.record, p.value_present, p.value]));
  return JSON.stringify([c.record, c.field, c.kind, c.result, c.kind !== "revision" && !c.relation.directed ? panels.toSorted() : panels]);
}

function evidenceKey(e: Finding["evidence"][number]): string {
  return JSON.stringify([e.source_url, e.locator, e.field, e.recorded_value]);
}

/** What a deeper search holds that the result it started from did not. Counted from the two checked results only. */
export function deeperGain(before: Finding, after: Finding): DeeperGain {
  const hadComparisons = new Set(before.comparisons.map(comparisonKey));
  const hadEvidence = new Set(before.evidence.map(evidenceKey));
  const fresh = after.comparisons.filter((c) => {
    const key = comparisonKey(c);
    if (hadComparisons.has(key)) return false;
    hadComparisons.add(key);
    return true;
  });
  return {
    differences: fresh.filter((c) => DIFFERS.has(c.result)).length,
    comparisons: fresh.length,
    records: [...new Set(after.scope.examined_records)].filter((record) => !before.scope.examined_records.includes(record)),
    evidence: after.evidence.filter((e) => {
      const key = evidenceKey(e);
      if (hadEvidence.has(key)) return false;
      hadEvidence.add(key);
      return true;
    }).length,
  };
}
