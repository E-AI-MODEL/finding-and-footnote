// At most three places to begin in a result. A suggestion from fixed rules with its reason beside it; the reader chooses.
import type { Comparison, Finding } from "./sil.schema";
import { inNews, recordsOf } from "./sil.story";
import { silentGaps } from "./sil.gold";
import { exploitedRecords } from "./sil.brief";
import { formatMoment } from "./sil.format";
import { changeTitle, cveOf, ratings, ratingTitle, sameBase, whatChanged, wordChange } from "./sil.reading";
import { groupComparisons, onlySmall, publisherName, fieldLabel, whitespaceOnly } from "./sil.summary";

export type StartPoint = {
  title: string; why: string; quote: string | null;
  /** The part of the page that holds the evidence, and the pages of the sources themselves. */
  part: "gold" | "differences" | null; links: { name: string; url: string }[];
  /** For following it into public projects with Agent Trace. */
  cves: string[];
};
const MOST = 3;
/** A changed word is only a place to start when it holds a number or can turn the meaning around. The rest stays in the list of changes. */
export const smallWords = (c: Comparison): boolean => { const w = wordChange(c); return w !== null && (w.spelling || !w.pairs.some((pair) => pair.some((x) => /\d|^\W*(?:not?|never|non|un|in|without|only|all|any)/i.test(x)))); };
const cvesIn = (...ids: string[]): string[] => ids.filter((id) => /^CVE-\d{4}-\d{4,7}$/.test(id)).slice(0, 4);

/** Dates of CISA that are still to come. In an open search a reader can act on these first. */
export function duePoints(finding: Finding): StartPoint[] {
  return (finding.scope.identifiers.length > 0 ? [] : exploitedRecords(finding).filter((x) => x.due !== "" && !x.passed).slice(0, 2)).map((e) => {
    const more = e.records.length > 3 ? `${e.records.length} vulnerabilities are` : `${e.records.join(" and ")} ${e.records.length === 1 ? "is" : "are"}`;
    return { title: `${more} exploited according to CISA.`, why: `Due date for US federal agencies: ${formatMoment(e.due) ?? e.due}. Check whether you use the product.`, quote: null, part: null, links: cvesIn(...e.records).map((id) => ({ name: id, url: `https://www.cve.org/CVERecord?id=${id}` })), cves: cvesIn(...e.records) };
  });
}

export function startPoints(finding: Finding): StartPoint[] {
  const cve = cveOf(finding), groups = groupComparisons(finding.comparisons);
  const out: StartPoint[] = duePoints(finding);
  const gold = finding.gold?.[0], silent = silentGaps(finding)[0];
  if (gold) out.push({ title: gold.title, why: "It stands out over the whole chain and passed the counter-check.", quote: null, part: "gold", links: [], cves: cvesIn(cve(gold.record)) });
  else if (silent) out.push({ title: silent.title, why: "The text names a product that the list leaves out.", quote: null, part: "gold", links: [], cves: cvesIn(cve(silent.record)) });
  for (const r of ratings(finding).slice(0, 2)) {
    out.push({ title: ratingTitle(r), why: `${r.text} Each source uses its own scale.`, quote: r.reason ? `${r.reason.publisher}: “${r.reason.text}”` : null, part: null, links: r.said.map((s) => ({ name: s.publisher, url: s.url })), cves: cvesIn(r.record) });
  }
  const differs = groups.discrepancies.find((c) => !sameBase(c));
  if (differs) {
    const sides = [...new Set(differs.panels.map((p) => publisherName(p.publisher)))];
    out.push({ title: `${sides.join(" and ")} differ on “${fieldLabel(differs.field, differs.field_label)}” of ${differs.record}.`, why: "Two sources show another value. Compare the dates before you rely on one of them.", quote: null, part: "differences", links: [], cves: cvesIn(cve(differs.record)) });
  }
  // Records that changed together are one place to start, not three times the same line.
  const together = (finding.stories ?? []).filter((s) => recordsOf(s).length > 1);
  const news = inNews(finding);
  for (const c of groups.changes.filter((x) => x.relevant && !onlySmall([x]) && !whitespaceOnly(x) && x.field !== "details_sha" && !smallWords(x))) {
    const what = whatChanged(c);
    if (out.length >= MOST) break;
    if (out.some((p) => p.title === changeTitle(c))) continue;
    const group = together.find((s) => recordsOf(s).includes(c.record));
    if (group) {
      if (!out.some((p) => p.title === group.title)) out.push({ title: group.title, why: "Look at one of them: the others changed in the same way.", quote: null, part: "differences", links: [], cves: cvesIn(...recordsOf(group)) });
      continue;
    }
    if (news.has(c.record)) continue;          // the news above says it already
    // A story says what became of the versions; the comparison only counts the entries.
    const story = c.field === "cna_affected" ? (finding.stories ?? []).find((s) => s.record === c.record && s.kind !== "context" && s.kind !== "arrival") : undefined;
    if (story) {
      out.push({ title: story.title, why: "One source changed its own record. A copy from before that day can still give the old answer.", quote: null, part: "differences", links: [], cves: cvesIn(cve(c.record)) });
      continue;
    }
    out.push({ title: changeTitle(c), why: what ?? "One source changed its own record. See what it said before and after.", quote: null, part: "differences", links: [], cves: cvesIn(cve(c.record)) });
  }
  return out.slice(0, MOST);
}

/** The vulnerability that a search was about, when there is exactly one. */
export function onlyCve(finding: Finding): string | null {
  const cve = cveOf(finding);
  const all = [...new Set([...finding.scope.identifiers, ...finding.scope.records].map(cve))].filter((id) => cvesIn(id).length > 0);
  return all.length === 1 ? (all[0] ?? null) : null;
}
