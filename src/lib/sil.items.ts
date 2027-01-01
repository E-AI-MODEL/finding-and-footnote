// The second layer of every result: one list of what came out, each thing once. This file only orders and points; every text comes from
// the result itself, and there is no score. What an item holds in full is the third layer, and its evidence the fourth.
import { highAlerts, nuggetName, type Nugget } from "./sil.alert";
import { isSilent, shortGold, chainOf, silentGaps, type Chain, type Gold } from "./sil.gold";
import { groupBy } from "./sil.groups";
import type { News } from "./sil.news";
import { plainQuestion, topQuestions } from "./sil.plain";
import { changeTitle, cveOf, ratings, ratingTitle, sameBase, whatChanged, type Rating } from "./sil.reading";
import type { Comparison, Finding, InquiryItem } from "./sil.schema";
import { duePoints, smallWords, type StartPoint } from "./sil.start";
import { recordsOf, untold, type Story } from "./sil.story";
import { fieldLabel, groupComparisons, onlySmall, publisherName } from "./sil.summary";
import { inPlain } from "./sil.words";

export const KINDS = ["To check", "News", "Golden nugget", "Deadline", "Missing", "Difference", "Change", "Question", "AI product page", "Raw text"] as const;
export type Kind = (typeof KINDS)[number];
type Body =
  | { type: "text"; nugget: Nugget } | { type: "news"; news: News } | { type: "gold"; gold: Gold } | { type: "due"; point: StartPoint }
  | { type: "chain"; chain: Chain } | { type: "rating"; rating: Rating } | { type: "compare"; rows: Comparison[] } | { type: "story"; story: Story }
  | { type: "question"; question: InquiryItem };
/** `minor` only stands in the whole list; `records` are the numbers that it is about. */
export type Item = { key: string; kind: Kind; title: string; why: string | null; records: string[]; minor: boolean; body: Body };

export const MOST = 5;
const ID = /^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/;
const ids = (...records: (string | null)[]): string[] => [...new Set(records.filter((r): r is string => r !== null && ID.test(r)))];
const byRecord = (rows: readonly Comparison[]): Comparison[][] => groupBy(rows, (c) => c.record);
const many = (rows: Comparison[], what: string): string | null => (rows.length > 1 ? `${rows.length} ${what} in this record.` : null);
const isText = (q: InquiryItem) => q.origin.startsWith("nugget_");
export const isAgentPage = (q: InquiryItem): boolean => q.origin.startsWith("agent_");

export function ofQuestion(q: InquiryItem): Item {
  return { key: `q-${q.id}`, kind: isText(q) ? "Raw text" : isAgentPage(q) ? "AI product page" : "Question", title: plainQuestion(q.open_question, q.subject), why: q.answer ?? null, records: ids(q.subject), minor: isText(q) || q.status !== "open", body: { type: "question", question: q } };
}

/** Everything that came out, in the order of the kinds and inside a kind in the order of the engine. */
export function itemsOf(finding: Finding): Item[] {
  const groups = groupComparisons(finding.comparisons), cve = cveOf(finding);
  const alerts = highAlerts(finding), stories = untold(finding);
  const asked = finding.inquiry?.inquiries ?? [];
  const first = topQuestions(asked, new Set());
  const all: Item[] = [
    ...alerts.map((n): Item => ({ key: `t-${(finding.nuggets ?? []).indexOf(n)}`, kind: "To check", title: nuggetName(n), why: "Not confirmed yet.", records: ids(...n.places.map((p) => p.record)), minor: false, body: { type: "text", nugget: n } })),
    ...(finding.fixes ?? []).map((n): Item => ({ key: `n-${n.id}`, kind: "News", title: n.title, why: inPlain(n).text, records: ids(n.record, ...(n.records ?? [])), minor: false, body: { type: "news", news: n } })),
    ...(finding.gold ?? []).map((n): Item => { const s = shortGold(n, chainOf(finding, n)); return { key: `g-${n.id}`, kind: "Golden nugget", title: s.title, why: s.text, records: ids(n.record), minor: false, body: { type: "gold", gold: n } }; }),
    ...duePoints(finding).map((p): Item => ({ key: `d-${p.cves.join("-")}`, kind: "Deadline", title: p.title, why: p.why, records: p.cves, minor: false, body: { type: "due", point: p } })),
    ...silentGaps(finding).filter(isSilent).map((c): Item => ({ key: `c-${c.id}`, kind: "Missing", title: c.title, why: "The text names a product that the list leaves out.", records: ids(c.record), minor: false, body: { type: "chain", chain: c } })),
    ...ratings(finding).map((r): Item => ({ key: `r-${r.record}`, kind: "Difference", title: ratingTitle(r), why: r.text, records: ids(r.record), minor: false, body: { type: "rating", rating: r } })),
    ...byRecord(groups.discrepancies).map((rows): Item => {
      const c = rows.find((x) => !sameBase(x)) ?? rows[0];
      const sides = c ? [...new Set(c.panels.map((p) => publisherName(p.publisher)))] : [];
      return { key: `x-${c?.record ?? ""}`, kind: "Difference", title: c ? `${sides.join(" and ")} differ on “${fieldLabel(c.field, c.field_label)}” of ${c.record}.` : "", why: many(rows, "differences"), records: ids(c?.record ?? null, c ? cve(c.record) : null), minor: rows.every(sameBase), body: { type: "compare", rows } };
    }),
    ...stories.map((s): Item => ({ key: `s-${s.id}`, kind: "Change", title: s.title, why: s.means || null, records: ids(...recordsOf(s)), minor: s.kind === "context" || s.kind === "arrival", body: { type: "story", story: s } })),
  ];
  // A change that a story or the news tells already is not told a second time; its comparison stands with the evidence.
  const told = new Set([...stories.flatMap(recordsOf), ...(finding.fixes ?? []).flatMap((n) => [n.record, ...(n.records ?? [])])]);
  for (const rows of byRecord(groups.changes.filter((c) => !told.has(c.record)))) {
    const c = rows.find((x) => x.relevant && !onlySmall([x])) ?? rows[0];
    if (c) all.push({ key: `v-${c.record}`, kind: "Change", title: changeTitle(c), why: whatChanged(c) ?? many(rows, "changes"), records: ids(c.record, cve(c.record)), minor: !c.relevant || rows.every((x) => onlySmall([x]) || smallWords(x)), body: { type: "compare", rows } });
  }
  // The same find is not shown as a text to check and as a question about that text.
  const shown = new Set(alerts.map((n) => n.question));
  all.push(...[...first, ...asked.filter((q) => !first.includes(q))].filter((q) => !shown.has(q.open_question)).map(ofQuestion));
  return all.toSorted((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind));
}

/** At most five for the overview: one of every kind first, so five different things stand there, then the rest in order. */
export function topItems(items: readonly Item[], most = MOST): Item[] {
  const open = items.filter((i) => !i.minor);
  const alerts = open.filter((i) => i.kind === "To check" || (i.body.type === "news" && i.body.news.level === "alert"));
  const one = KINDS.flatMap((kind) => open.find((i) => i.kind === kind) ?? []);
  const chosen = new Set([...new Set([...alerts, ...one, ...open])].slice(0, most));
  return items.filter((i) => chosen.has(i));
}

/** The open questions about the same record: what somebody can do next with this item. */
export function questionsAbout(items: readonly Item[], item: Item): Item[] {
  return items.filter((i) => i.key !== item.key && i.kind === "Question" && i.body.type === "question" && i.body.question.status === "open" && i.records.some((r) => item.records.includes(r)));
}
