// What was new in the CVE list during the period, in words. The engine reads and orders; nothing here weighs anything.
import { formatMoment } from "./sil.format";
import type { Finding } from "./sil.schema";

export type Publications = NonNullable<Finding["publications"]>;
export type Publication = Publications["followed"][number];

const count = (n: number, one: string): string => `${n.toLocaleString("en-US")} ${one}${n === 1 ? "" : "s"}`;

/** How much was new, how much of it was read, and what stayed unread. */
export function publicationsText(p: Publications): string {
  const unread = p.listed_records - p.read_records;
  return `${count(p.listed_records, "new CVE record")} ${p.listed_records === 1 ? "was" : "were"} listed${p.cut_off ? " in the part of the list that was read" : ""}. ${p.read_records === p.listed_records ? "All were" : `${p.read_records.toLocaleString("en-US")} ${p.read_records === 1 ? "was" : "were"}`} read, from ${count(p.publications, "publication")}.` +
    (unread > 0 ? ` ${count(unread, "record")} ${unread === 1 ? "was" : "were"} not read: this run had no room for more. That says nothing about their weight.` : "");
}

export const publicationTitle = (p: Publication): string => `${p.author}: ${p.records === 1 ? p.lead : `${p.records} CVEs in one publication`}`;

/** Why this one was looked at, only in facts that its author states. */
export function publicationWhy(p: Publication): string {
  const why = [p.own_product ? "the author writes about its own product" : "", p.critical_open ? "the author rates one as critical, over the network and without a login" : ""].filter(Boolean);
  return `First listed ${formatMoment(p.first_at) ?? p.first_at}.${why.length > 0 ? ` Looked at because ${why.join(", and ")}.` : ""}`;
}

export const PUBLICATIONS_INTRO = "One publication can hold many CVEs. The order of looking is a choice within a small budget, not a claim about urgency.";

/** The section for a report file. */
export function publicationsLines(finding: Finding): string[] {
  const p = finding.publications;
  if (!p) return [];
  return ["### New in the CVE list", "", publicationsText(p), "", PUBLICATIONS_INTRO, "",
    ...p.followed.flatMap((row) => [`- ${publicationTitle(row)}`, `  - ${publicationWhy(row)}`, ...(row.products.length > 0 ? [`  - Products: ${row.products.join(", ")}`] : []), `  - Looked at further: ${row.lead}`, ...(row.address ? [`  - Address the author gives: ${row.address}`] : [])]), ""];
}
