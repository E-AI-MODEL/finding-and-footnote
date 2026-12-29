// The news of one check on one page, to scan and to pass on, and how it was picked. The sentences come from sil.words.ts.
import type { Card } from "./sil.card";
import { effectLines } from "./sil.effect";
import { formatMoment } from "./sil.format";
import { LEVELS, newsDay } from "./sil.news";
import type { Finding } from "./sil.schema";
import { inPlain } from "./sil.words";

/** The whole digest to pass on, in the order of the result. The visitor's own list plays no part in it. */
export function digestCard(finding: Pick<Finding, "fixes">, at: string): Card {
  const news = finding.fixes ?? [];
  return {
    tag: "Digest", day: formatMoment(at.slice(0, 10)) ?? at.slice(0, 10), title: `Security news in short: ${news.length} ${news.length === 1 ? "item" : "items"}`, records: null,
    rows: news.map((n) => { const p = inPlain(n); return { label: p.about, lines: [...(p.what ? [p.what] : []), p.text, ...(n.effect ? effectLines(n.effect).slice(0, 1) : []), `Ask: ${p.ask}`, `${n.rating ?? "No severity rating yet"}. ${p.sure}. ${n.record}, ${newsDay(n)}.`] }; }),
    links: [], limit: null, about: null, check: null, at, own: false,
  };
}

/** How this news was picked, with the numbers of this one check. */
export function pickedBy(finding: Partial<Pick<Finding, "sources" | "fixes">>): string[] {
  const read = (finding.sources ?? []).filter((s) => s.retrieved > 0);
  const files = read.reduce((sum, s) => sum + s.retrieved, 0);
  const levels = LEVELS.filter(([level]) => finding.fixes?.some((n) => n.level === level)).map(([, name]) => name.toLowerCase());
  return [
    ...(files > 0 ? [`This check read ${files} ${files === 1 ? "answer" : "answers"} from ${read.length} ${read.length === 1 ? "source" : "sources"}: ${read.map((s) => s.publisher).join(", ")}.`] : []),
    "Three things make news: a source reports an attack, a later record contradicts a fix, or a product that was attacked before gets a critical weakness that needs no login.",
    "Each item is held against other sources. A list that copies another counts as the same voice.",
    `Attacks stand first, then what is severe and seen in a second place, then the rating.${levels.length > 0 ? ` In this digest: ${levels.join(", ")}.` : ""} Software on your list moves up.`,
    "When sources disagree, the news follows the newest version of the CVE record, and the other value stays next to it.",
    "The sentences are fixed and filled with values from the records. Each value links to its source in the card below.",
  ];
}
