// The outcome of a run in a few fixed lines: what is missing, what changed, where sources differ and what was not looked at.
// "Nothing found" is said too, so a short list never looks like a clean bill.
import { silentGaps } from "./sil.gold";
import { sourceWarnings } from "./sil.labels";
import type { Finding } from "./sil.schema";
import { groupComparisons, onlySmall } from "./sil.summary";

export type OutcomeRow = { label: string; text: string; found: boolean };

const names = (items: readonly string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1) ?? ""}`);
function records(rows: readonly { record: string }[]): string {
  const all = [...new Set(rows.map((r) => r.record))];
  return all.length <= 3 ? names(all) : `${all.slice(0, 2).join(", ")} and ${all.length - 2} more`;
}

export function outcomeRows(finding: Finding): OutcomeRow[] {
  const missing = [...silentGaps(finding), ...(finding.gold ?? []).filter((n) => n.kind === "omission")];
  const g = groupComparisons(finding.comparisons);
  const skipped = [...new Set(sourceWarnings(finding).map((w) => w.source))];
  return [
    { label: "Missing", found: missing.length > 0, text: missing.length === 0 ? "No product was silently left out of a list." : `A product list leaves something out: ${records(missing)}.` },
    { label: "Changed", found: g.changes.length > 0 && !onlySmall(g.changes), text: g.changes.length === 0 ? "No change found." : onlySmall(g.changes) ? `Nothing important: ${g.changes.length} ${g.changes.length === 1 ? "change" : "changes"} in reference links or spacing only, in ${records(g.changes)}.` : `${g.changes.length} ${g.changes.length === 1 ? "change" : "changes"}, in ${records(g.changes)}.` },
    { label: "Different", found: g.discrepancies.length > 0, text: g.discrepancies.length === 0 ? "The sources do not contradict each other." : `The sources do not agree on ${records(g.discrepancies)}.` },
    { label: "Not checked", found: skipped.length > 0, text: skipped.length === 0 ? "Every source that was asked gave an answer." : `${names(skipped)} did not answer fully. Something may be missing there.` },
  ];
}
