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

/** Existing engine leads only. The raw question is neither needed nor included. */
export function deepSearchInput(finding: Finding): DeepSearchInput | null {
  const seen = new Set([scopeQuery(finding.scope)]);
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
