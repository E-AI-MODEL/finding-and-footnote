// One news item to take along: as text for the clipboard, and drawn as the card on the page. Both hold what the item says and nothing
// about the visitor: their software and version stay on the device.
import { formatMoment } from "./sil.format";
import { DECIDE, LEVELS, newsDay, newsRows, type News } from "./sil.news";
import { safeUrl } from "./sil.report";

export const SITE = "sil.eaimodel.nl";
const MAX_LINKS = 5;

export const cardName = (n: News) => `SIL-${n.record}.png`;
export const cardLevel = (n: News) => LEVELS.find(([level]) => level === n.level)?.[1] ?? "News";
export const cardRows = (n: News) => newsRows(n).filter(([label]) => DECIDE.includes(label));
export const severityOf = (n: News) => /^(\w+)(?: \((\d+(?:\.\d)?)\))?$/.exec(n.rating ?? "");
export function severityText(n: News): string {
  const said = severityOf(n);
  return said ? `${said[1]}${said[2] ? `, ${said[2]} out of 10` : ""}` : "No severity rating yet";
}
export const readLine = (n: News, at: string) => `Read on ${formatMoment(at) ?? at}. Records can change: check ${n.record} for the latest.`;

/** Plain text that also reads well in a chat or a mail. */
export function cardText(n: News, at: string): string {
  const links = [...new Set([`https://www.cve.org/CVERecord?id=${n.record}`, ...[...n.steps, ...n.confirmed, ...n.behind].map((s) => s.url)])].filter((url) => url && safeUrl(url)).slice(0, MAX_LINKS);
  return [
    `${cardLevel(n)}, ${newsDay(n)}`, n.title, `Severity: ${severityText(n)}`, "",
    ...cardRows(n).flatMap(([label, text]) => [label, text, ""]),
    "Sources", ...links, "",
    readLine(n, at), `Project SIL, https://${SITE}`,
  ].join("\n");
}
