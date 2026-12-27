// One card to take along, from any function: as text for the clipboard, as Markdown, and drawn as on the page (sil.card-image.ts).
// It holds what the result says. What the visitor uses, and their own notes, are never on it.
import { formatMoment } from "./sil.format";
import { safeUrl } from "./sil.report";
import type { TrailRecord } from "./sil.trail";

export type Card = {
  /** The small capitals on top: what kind of card, and its day. */
  tag: string; day: string;
  title: string;
  /** The records on a line, or null when no drawing would be true. */
  records: readonly TrailRecord[] | null;
  /** The severity that a source gave, null when it gave none, and left out where severity is not the point. */
  rating?: string | null | undefined;
  rows: { label: string; lines: string[] }[];
  links: string[];
  /** What the card does not show. */
  limit: string | null;
  /** The record to look up again, and where anybody can check it in the app. */
  about: string | null; check: string | null;
  at: string;
  /** True when it holds values from the visitor's own log. */
  own: boolean;
};

export const SITE = "sil.eaimodel.nl";
const MAX_LINKS = 6;

const severity = (rating: string) => /^(\w+)(?: \((\d+(?:\.\d)?)\))?$/.exec(rating);
export const severityWord = (rating: string | null): string => (rating ? (severity(rating)?.[1]?.toLowerCase() ?? "") : "");
export function severityText(rating: string | null): string {
  const said = rating ? severity(rating) : null;
  return said ? `${said[1]}${said[2] ? `, ${said[2]} out of 10` : ""}` : "No severity rating yet";
}

export const readLine = (c: Card): string => `Read on ${formatMoment(c.at) ?? c.at}.${c.about ? ` Records can change: check ${c.about} for the latest.` : ""}`;
export const linksOf = (c: Card): string[] => [...new Set(c.links)].filter((url) => url !== "" && safeUrl(url)).slice(0, MAX_LINKS);

export const fileName = (c: Card, ending: "png" | "md"): string => {
  const name = (c.about ?? c.title).replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "card";
  return `SIL-${name}.${ending}`;
};

/** Plain text that also reads well in a chat or a mail. */
export function cardText(c: Card): string {
  const links = linksOf(c);
  return [
    [c.tag, c.day].filter(Boolean).join(", "), c.title, ...(c.rating === undefined ? [] : [`Severity: ${severityText(c.rating)}`]), "",
    ...c.rows.flatMap(({ label, lines }) => [label, ...(lines.length > 1 ? lines.map((line) => `- ${line}`) : lines), ""]),
    ...(links.length > 0 ? ["Sources", ...links, ""] : []),
    ...(c.limit ? [c.limit] : []), readLine(c), `Project SIL, ${c.check ?? `https://${SITE}`}`,
  ].join("\n");
}

/** Text from a source stays text: it cannot add a link, a picture or a page element to somebody's ticket. */
const plain = (text: string) => text.replace(/\s*\n\s*/g, " ").replace(/([\\`<[\]])/g, "\\$1");

/** For a ticket, GitHub, Notion or another place that reads Markdown. */
export function cardMarkdown(c: Card): string {
  const links = linksOf(c);
  return [
    `## ${plain(c.title)}`, "",
    [`**${plain(c.tag)}**`, c.day, ...(c.rating === undefined ? [] : [`Severity: ${severityText(c.rating)}`])].filter(Boolean).join(" · "), "",
    ...(c.records ? [`| ${c.records.map((r) => plain(r.name).replaceAll("|", "\\|")).join(" | ")} |`, `|${c.records.map(() => " --- |").join("")}`, `| ${c.records.map((r) => (r.state === "same" ? plain(r.value) : `**${plain(r.value)}**`).replaceAll("|", "\\|")).join(" | ")} |`, ""] : []),
    ...c.rows.flatMap(({ label, lines }) => [`**${plain(label)}**`, "", ...(lines.length > 1 ? lines.map((line) => `- ${plain(line)}`) : lines.map(plain)), ""]),
    ...(links.length > 0 ? ["**Sources**", "", ...links.map((url) => `- <${url}>`), ""] : []),
    ...(c.limit ? [`_${plain(c.limit)}_`, ""] : []),
    `${readLine(c)} [Project SIL](${c.check ?? `https://${SITE}`})`, "",
  ].join("\n");
}
