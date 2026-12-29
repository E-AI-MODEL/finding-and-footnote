// News that has not reached everyone: somebody did what a record said, and is still affected. The sentences come from
// backend/sil_explorer/fixes.py, built from the captured records; this file only puts them in order and names the level.
import { effectRows } from "./sil.effect";
import { formatMoment } from "./sil.format";
import type { Finding } from "./sil.schema";
import { inPlain } from "./sil.words";

export type News = NonNullable<Finding["fixes"]>[number];

export const LEVELS = [["alert", "High alert"], ["early", "Early news"], ["confirmed", "Confirmed"], ["single", "One source so far"]] as const satisfies readonly (readonly [News["level"], string])[];

export const newsHead = (n: News): string => (LEVELS.find(([level]) => level === n.level)?.[1] ?? "News").toUpperCase();

export type NewsRow = [label: string, text: string, sources?: { publisher: string; url: string }[]];

/** What goes along on a card that somebody copies or shares. On the page less stands open (NewsView.tsx). */
export const DECIDE: readonly string[] = ["In short", "What can happen", "Affected products", "What is it", "Why it matters", "What to do", "Who says so", "How well known"];

/** What to know, in the order in which someone decides: the news in one plain sentence, what the product is, what happened, how much it matters, what to do, who says so and who is behind. */
export function newsRows(n: News): NewsRow[] {
  const behind = n.behind.map((p) => `${p.publisher}: ${p.text.charAt(0).toLowerCase()}${p.text.slice(1)}`).join(" ");
  const from = (of: "what" | "who") => (n.about ?? []).filter((s) => s.of === of);
  const { about, text } = inPlain(n);
  return [["In short", `${about}: ${text.charAt(0).toLowerCase()}${text.slice(1)}`], ...(n.what ? [["What is it", n.what, from("what")] satisfies NewsRow] : []), ["What happened", n.happened], ...effectRows(n.effect), ["Why it matters", n.impact], ["What to do", n.do], ["Who says so", n.said], ...(n.who ? [["Who is that", n.who, from("who")] satisfies NewsRow] : []), ...(n.heard ? [["How well known", n.heard] satisfies NewsRow] : []), ...(behind ? [["Still behind", behind] satisfies NewsRow] : [])];
}

/** The day of the news: when it was published, or when a record was corrected. */
export const newsDay = (n: News): string => { const at = (n.kind === "attacked" || n.kind === "fresh" ? n.steps[0] : n.steps.at(-1))?.at ?? ""; return formatMoment(at.slice(0, 10)) ?? at.slice(0, 10); };

const read = (file: string | null | undefined): string => (file ? ` (the file that was read: ${file})` : "");

/** The top of a report file. */
export function newsLines(finding: Finding): string[] {
  return (finding.fixes ?? []).flatMap((n) => [`> # ${newsHead(n)}: ${n.title}`, ">", ...newsRows(n).flatMap(([label, text, sources]) => [`> **${label}:** ${text}${sources?.length ? ` (${sources.map((s) => `${s.publisher}: ${s.url}`).join("; ")})` : ""}`, ">"]),
    ...n.steps.map((s) => `> - ${formatMoment(s.at.slice(0, 10)) ?? s.at}: ${s.text}${s.url ? ` ${s.url}` : ""}${read(s.file)}`), ...[...n.confirmed, ...n.behind].map((p) => `> - ${p.publisher}: ${p.text}${p.url ? ` ${p.url}` : ""}${read(p.file)}`), ""]);
}
