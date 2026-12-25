// News that has not reached everyone: somebody did what a record said, and is still affected. The sentences come from
// backend/sil_explorer/fixes.py, built from the captured records; this file only puts them in order and names the level.
import { formatMoment } from "./sil.format";
import type { Finding } from "./sil.schema";

export type News = NonNullable<Finding["fixes"]>[number];

export const LEVELS = [["alert", "High alert"], ["early", "Early, from the publisher itself"], ["confirmed", "Confirmed"], ["single", "One source so far"]] as const satisfies readonly (readonly [News["level"], string])[];

export const newsHead = (n: News): string => (LEVELS.find(([level]) => level === n.level)?.[1] ?? "News").toUpperCase();

/** What to know, in the order in which someone decides: what it is, how much it matters, who says so, who is behind, what to do. */
export function newsRows(n: News): [string, string][] {
  const behind = n.behind.map((p) => `${p.publisher}: ${p.text.charAt(0).toLowerCase()}${p.text.slice(1)}`).join(" ");
  return [["What happened", n.happened], ["Why it matters", n.impact], ["Who says so", n.said], ...(behind ? [["Still behind", behind] satisfies [string, string]] : []), ["What to do", n.do]];
}

/** The top of a report file. */
export function newsLines(finding: Finding): string[] {
  return (finding.fixes ?? []).flatMap((n) => [`> # ${newsHead(n)}: ${n.title}`, ">", ...newsRows(n).flatMap(([label, text]) => [`> **${label}:** ${text}`, ">"]),
    ...n.steps.map((s) => `> - ${formatMoment(s.at.slice(0, 10)) ?? s.at}: ${s.text}${s.url ? ` ${s.url}` : ""}`), ...[...n.confirmed, ...n.behind].map((p) => `> - ${p.publisher}: ${p.text}${p.url ? ` ${p.url}` : ""}`), ""]);
}
