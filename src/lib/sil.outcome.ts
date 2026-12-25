// The outcome of a run in a few fixed lines: what is missing, what changed, where sources differ and what was not looked at.
// "Nothing found" is said too, so a short list never looks like a clean bill.
import { silentGaps } from "./sil.gold";
import { sourceWarnings } from "./sil.labels";
import { ratings, sameBase, whatChanged, wordChange } from "./sil.reading";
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
  const rated = ratings(finding);
  const compared = finding.comparisons.filter((c) => c.kind === "plain" || c.kind === "lineage").length;
  const [only] = g.changes.filter((c) => !onlySmall([c]));
  const spelling = g.changes.filter((c) => wordChange(c)?.spelling).length, links = g.changes.filter((c) => onlySmall([c])).length;
  const minor = [...(spelling > 0 ? [`${spelling} ${spelling === 1 ? "looks like a spelling correction" : "look like spelling corrections"}`] : []), ...(links > 0 ? [`${links} ${links === 1 ? "concerns" : "concern"} only links or spacing`] : [])];
  const what = only && g.changes.filter((c) => !onlySmall([c])).length === 1 ? whatChanged(only) : null;
  const apart = g.discrepancies.filter((c) => !sameBase(c)), extra = g.discrepancies.filter((c) => sameBase(c));
  const different = [
    ...(apart.length > 0 ? [`The sources do not agree on ${records(apart)}.`] : []),
    ...(extra.length > 0 ? [`For ${records(extra)} the base score parts are the same; one source adds temporal or environmental parts.`] : []),
    ...(rated.length > 0 ? [`Sources rate ${records(rated)} differently.${rated.length === 1 && rated[0] ? ` ${rated[0].text}` : ""}`] : []),
  ];
  const skipped = [...new Set(sourceWarnings(finding).map((w) => w.source))];
  return [
    { label: "Missing", found: missing.length > 0, text: missing.length === 0 ? "No product was found that a list silently leaves out." : `A product list leaves something out: ${records(missing)}.` },
    { label: "Changed", found: g.changes.length > 0 && !onlySmall(g.changes), text: g.changes.length === 0 ? "No change found." : onlySmall(g.changes) ? `Nothing important: ${g.changes.length} ${g.changes.length === 1 ? "change" : "changes"} in reference links or spacing only, in ${records(g.changes)}.` : `${g.changes.length} ${g.changes.length === 1 ? "change" : "changes"}, in ${records(g.changes)}.${what ? ` ${what}` : ""}${minor.length > 0 && !(what && spelling > 0) ? ` Of these, ${minor.join(" and ")}.` : ""}` },
    { label: "Different", found: different.length > 0, text: different.length > 0 ? different.join(" ") : compared === 0 ? "No value of two sources could be compared." : `No difference in the ${compared === 1 ? "one value" : `${compared} values`} that could be compared. Running text was not compared.` },
    { label: "Not checked", found: skipped.length > 0, text: skipped.length === 0 ? "Every source that was asked gave an answer." : `${names(skipped)} did not answer fully. Something may be missing there.` },
  ];
}
