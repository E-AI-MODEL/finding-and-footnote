// News that has not reached everyone: a version that counted as the fix and no longer does. In plain words, in this order:
// what it is, how much it matters, who says so, who is still behind, and what to do. Nothing here adds a statement or a score.
import { formatMoment } from "./sil.format";
import type { Finding } from "./sil.schema";

export type News = NonNullable<Finding["fixes"]>[number];

const day = (at: string): string => formatMoment(at.slice(0, 10)) ?? at.slice(0, 10);
const names = (items: readonly string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1) ?? ""}`);

/** How much it matters, in the words of others: the author's rating, and whether CISA lists it as used in attacks. */
export function newsImpact(n: News): string {
  const rated = n.rating ? `Rated ${n.rating.charAt(0).toLowerCase()}${n.rating.slice(1)} by ${n.author}.` : `${n.author} gives no rating.`;
  return `${rated}${n.exploited === true ? " CISA lists it as used in attacks." : n.exploited === false ? " Not on CISA’s list of vulnerabilities used in attacks." : ""}`;
}

export function newsSaidBy(n: News): string {
  const others = [...new Set(n.confirmed.map((p) => p.publisher))];
  return `${n.author}, the author of the record, corrected it on ${day(n.steps[1]?.at ?? "")}.${others.length > 0 ? ` Also reported in ${names(others)}.` : " No second source was found yet, so this stands on one source."}`;
}

export const newsBehind = (n: News): string | null => (n.behind.length > 0 ? n.behind.map((p) => `${p.publisher}: ${p.text.charAt(0).toLowerCase()}${p.text.slice(1)}`).join(" ") : null);

/** The two moments as one short account. */
export function newsHappened(n: News): string {
  const [was, now] = n.steps;
  return was && now ? `On ${day(was.at)}: ${was.text.charAt(0).toLowerCase()}${was.text.slice(1)} Since ${day(now.at)} that is no longer so: ${now.text.charAt(0).toLowerCase()}${now.text.slice(1)}` : "";
}

export function newsRows(n: News): [string, string][] {
  const behind = newsBehind(n);
  return [["What happened", newsHappened(n)], ["Why it matters", `Whoever made that update followed the record, and can think that the problem is solved. ${newsImpact(n)}`], ["Who says so", newsSaidBy(n)], ...(behind ? [["Still behind", behind] satisfies [string, string]] : []), ["What to do", n.do]];
}

/** The top of a report file. */
export function newsLines(finding: Finding): string[] {
  const all = finding.fixes ?? [];
  if (all.length === 0) return [];
  return all.flatMap((n) => [`> # ${n.level === "alert" ? "HIGH ALERT" : "NEWS"}: ${n.title}`, ">", ...newsRows(n).flatMap(([label, text]) => [`> **${label}:** ${text}`, ">"]),
    ...n.steps.map((s) => `> - ${day(s.at)}: ${s.text}${s.url ? ` ${s.url}` : ""}`), ...[...n.confirmed, ...n.behind].map((p) => `> - ${p.publisher}: ${p.text}${p.url ? ` ${p.url}` : ""}`), ""]);
}
