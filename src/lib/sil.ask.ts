// Searches the results that are kept on this device and gives back their passages as they are. No AI model is used and
// nothing is sent. The ranking (BM25 and TF-IDF, the newest version first) follows the RAG EAT Starter Kit of E-AI-MODEL.
// The rule for staying silent is stricter than there: one shared word is not enough to call a passage an answer.
import { outcomeText } from "./sil.carried";
import type { Finding } from "./sil.schema";
import { recordsOf } from "./sil.story";
import { STAGE, STATE, type AgentTrace } from "./sil.trace";

export type Passage = {
  /** What it is: a comparison, a value from a source, an open question. */
  kind: string;
  text: string;
  /** Words that say what the passage is about but are not part of it, such as the field and the publisher. */
  about: string;
  record: string;
  /** Who said it and in which version, so an old value is never taken for the present one. */
  from: string;
  /** The page of the source itself, when the passage is one value from one source. */
  url: string | null;
  /** The result that holds it; null for the trace that is open in this tab. */
  run: string | null;
  at: string;
};
export type Hit = Passage & { score: number; /** Other results that hold the same passage. */ also: number };
export type Answer = { hits: Hit[]; /** Words of the question that no result holds. */ missing: string[]; words: string[] };

const STOP = new Set(("a an the of for in on to from with and or by at as it its this that these those is are was were be been do does did has have had can could will would should may there here " +
  "what which when where who whom why how say says said tell show shows me my i you your we our any all about than then not " +
  "de het een van voor wat welke wanneer waar wie waarom hoe zijn heeft hebben dat dit die er met en of door op te bij om als").split(" "));
const IDENTIFIER = /^(?:cve-\d{4}-\d{4,}|ghsa(?:-[0-9a-z]{4}){3})$/;
const K1 = 1.5, B = 0.75, FLOOR = 0.3, MOST = 6;

const stem = (word: string): string => (/^[a-z]{4,}$/.test(word) ? word.replace(/(?:ies|ied)$/, "y").replace(/(?:ing|ed|es|s|e)$/, "") : word);
export function tokens(text: string): string[] {
  return (text.toLowerCase().match(/cve-\d{4}-\d{4,}|ghsa(?:-[0-9a-z]{4}){3}|\d+(?:[.-]\d+)+|[\p{L}\p{N}]+/gu) ?? []).map(stem);
}
/** The words of a question that carry it, once each. */
export function questionWords(question: string): string[] {
  const words = question.toLowerCase().match(/cve-\d{4}-\d{4,}|ghsa(?:-[0-9a-z]{4}){3}|\d+(?:[.-]\d+)+|[\p{L}\p{N}]+/gu) ?? [];
  return [...new Map(words.filter((word) => !STOP.has(word) && word.length > 1).map((word) => [stem(word), word])).values()];
}

/** Every passage of one result: what was compared, what a source said, what stayed open. */
export function passagesOf(finding: Finding, run: string): Passage[] {
  const at = finding.observed_at;
  const out: Passage[] = [];
  const add = (kind: string, text: string, about: string, record: string, url: string | null = null, from = "") => { if (text.trim()) out.push({ kind, text, about, record, from, url, run, at }); };
  if (finding.conclusion) add("Conclusion", finding.conclusion.sentence, "", finding.scope.identifiers[0] ?? "");
  else add("Answer", finding.answer, "", finding.scope.identifiers[0] ?? "");
  for (const c of finding.comparisons) add("Comparison", c.statement || c.panels.map((p) => `${p.publisher}: ${p.value}`).join(". "), `${c.field_label} ${c.record}`, c.record);
  for (const e of finding.evidence) add("Source value", `${e.field_label}: ${e.value_full ?? e.value_display ?? e.recorded_value}`, `${e.publisher} ${e.record}`, e.record, e.source_url, `${e.publisher}, ${e.version_at ? `version of ${e.version_at.slice(0, 10)}` : "version date not stated"}`);
  for (const n of finding.fixes ?? []) add("News", `${n.title} ${n.happened} ${n.do}`, `${(n.records ?? [n.record]).join(" ")} ${n.what ?? ""}`, n.record, n.steps[0]?.url ?? null, n.said);
  for (const s of finding.stories ?? []) add("What happened", `${s.title} ${s.means ?? ""} ${s.steps.map((x) => x.text).join(" ")}`, recordsOf(s).join(" "), s.record, s.steps[0]?.url ?? null);
  for (const n of finding.gold ?? []) add("Golden nugget", `${n.title} ${n.why}`, n.record, n.record);
  for (const c of finding.chains ?? []) add("Fact over the chain", c.title, `${c.record} ${c.stations.map((s) => s.publisher).join(" ")}`, c.record, c.stations[0]?.url || null);
  for (const n of finding.nuggets ?? []) add("Unusual text", `${n.what}. ${n.passage}`, `${n.record} ${n.places.map((p) => p.publisher).join(" ")}`, n.record, n.places[0]?.url ?? null);
  for (const row of finding.carried?.asked ?? []) add("Question asked again", `${row.question} ${outcomeText(row)}.${row.found ? ` ${row.found}` : ""}`, row.step, row.record, row.url);
  for (const q of finding.open_questions) add("Open question", q.text, q.subject ?? "", q.record);
  for (const i of finding.inquiry?.inquiries ?? []) add("Open question", i.open_question, `${i.subject ?? ""} ${i.hypothesis}`, i.subject ?? "");
  for (const text of finding.not_established) add("Not established", text, "", "");
  return out;
}

/** The trace that is open in this tab. It is not kept, so it is only searched while it is there. */
export function passagesOfTrace(trace: AgentTrace): Passage[] {
  const base = { from: "", url: null, run: null, at: trace.created_at };
  return [
    ...trace.steps.map((s): Passage => ({ ...base, kind: `Agent Trace, ${STATE[s.state].toLowerCase()}`, text: [s.headline, ...s.facts.map((f) => `${f.label}: ${f.value}`)].join(". "), about: `${STAGE[s.stage]} ${s.source}`, record: s.source, url: s.url })),
    ...trace.questions.map((q): Passage => ({ ...base, kind: "Agent Trace, open question", text: q.question, about: q.why, record: "" })),
  ];
}

function scaled(scores: number[]): number[] {
  const some = scores.filter((s) => s > 0);
  const low = Math.min(...some), range = Math.max(...some) - low;
  return scores.map((s) => (s <= 0 ? 0 : range < 1e-12 ? 1 : (s - low) / range));
}

type Counted = { counts: Map<string, number>; length: number };
const known = new WeakMap<Passage, Counted>();
/** The words of a passage with how often each occurs. Kept per passage: the suggestions ask many questions in a row. */
function counted(p: Passage): Counted {
  const before = known.get(p);
  if (before) return before;
  const counts = new Map<string, number>();
  const all = tokens(`${p.record} ${p.about} ${p.text}`);
  for (const token of all) counts.set(token, (counts.get(token) ?? 0) + 1);
  const made = { counts, length: all.length };
  known.set(p, made);
  return made;
}

/** The passages that hold enough of the question, best first. None when nothing does; the words that occur nowhere are named. */
export function ask(question: string, passages: Passage[]): Answer {
  const words = questionWords(question);
  const terms = words.map(stem);
  if (terms.length === 0 || passages.length === 0) return { hits: [], missing: [], words };
  const docs = passages.map(counted);
  const n = docs.length, average = docs.reduce((sum, d) => sum + d.length, 0) / n;
  const spread = new Map<string, number>();
  for (const { counts } of docs) for (const token of counts.keys()) spread.set(token, (spread.get(token) ?? 0) + 1);
  const df = (token: string) => spread.get(token) ?? 0;
  const idf = (token: string) => Math.log((n + 1) / (df(token) + 1)) + 1;
  const length = Math.hypot(...terms.map(idf));
  const bm25 = scaled(docs.map(({ counts, length: size }) => terms.reduce((sum, t) => {
    const f = counts.get(t) ?? 0;
    return f ? sum + (Math.log(1 + (n - df(t) + 0.5) / (df(t) + 0.5)) * f * (K1 + 1)) / (f + K1 * (1 - B + (B * size) / average)) : sum;
  }, 0)));
  const cosine = scaled(docs.map(({ counts }) => {
    let norm = 0;
    for (const [token, f] of counts) norm += (f * idf(token)) ** 2;
    return terms.reduce((sum, t) => sum + (counts.get(t) ?? 0) * idf(t) ** 2, 0) / (Math.sqrt(norm) * length || 1);
  }));
  // Up to two words: all of them. More: most of them. A number that names a record is never optional.
  const enough = terms.length <= 2 ? terms.length : Math.ceil(terms.length * 0.6);
  const named = terms.filter((t) => IDENTIFIER.test(t));
  const found = passages.flatMap((p, i): Hit[] => {
    const counts = docs[i]?.counts;
    if (!counts || named.some((t) => !counts.has(t)) || terms.filter((t) => counts.has(t)).length < enough) return [];
    return [{ ...p, score: ((bm25[i] ?? 0) + (cosine[i] ?? 0)) / 2, also: 0 }];
  });
  const best = Math.max(0, ...found.map((h) => h.score));
  // The same passage in more results is shown once, from the newest one.
  const once = new Map<string, Hit & { runs: Set<string | null> }>();
  for (const hit of found.filter((h) => h.score >= best * FLOOR).toSorted((a, b) => b.at.localeCompare(a.at))) {
    const key = `${hit.kind === "Conclusion" ? "Comparison" : hit.kind}|${hit.from}|${hit.text}`;
    const known = once.get(key);
    if (known) { known.runs.add(hit.run); known.score = Math.max(known.score, hit.score); } else once.set(key, { ...hit, runs: new Set([hit.run]) });
  }
  const hits = [...once.values()].map(({ runs, ...hit }) => ({ ...hit, also: runs.size - 1 })).toSorted((a, b) => b.score - a.score || b.at.localeCompare(a.at)).slice(0, MOST);
  return { hits, missing: words.filter((word) => df(stem(word)) === 0), words };
}

const TEMPLATES: ((record: string) => string)[] = [
  (r) => `When is ${r} due?`, (r) => `What changed for ${r}?`, (r) => `Is ransomware use known for ${r}?`, (r) => `Which versions are affected by ${r}?`, (r) => `What is the CVSS score of ${r}?`,
];

/** Questions that the passages can answer: a question is only offered when its first passage holds every word of it. */
export function suggest(all: Passage[], most = 4): string[] {
  const passages = all.filter((p) => p.text.length <= 600); // long source texts would hold up a phone, and a question needs one short answer
  const records = [...new Set(passages.toSorted((a, b) => b.at.localeCompare(a.at)).filter((p) => p.run !== null && p.record).map((p) => p.record))].slice(0, 6);
  const works = (question: string) => {
    const hit = ask(question, passages).hits[0];
    const held = new Set(hit ? tokens(`${hit.record} ${hit.about} ${hit.text}`) : []);
    return hit !== undefined && questionWords(question).every((word) => held.has(stem(word)));
  };
  const used = new Set<string>();
  return TEMPLATES.flatMap((make) => {
    // Another record for each question where that is possible, so the suggestions do not all name the newest one.
    const record = [...records.filter((r) => !used.has(r)), ...records.filter((r) => used.has(r))].find((r) => works(make(IDENTIFIER.test(r.toLowerCase()) ? r : r.replaceAll(/[:-]/g, " "))));
    if (!record) return [];
    used.add(record);
    return [make(IDENTIFIER.test(record.toLowerCase()) ? record : record.replaceAll(/[:-]/g, " "))];
  }).slice(0, most);
}

export type Part = { at: number; text: string; found: boolean };
/** The part of a passage around the first word that was found, with those words marked. Says when it is not the whole. */
export function excerpt(text: string, words: string[], size = 420): { parts: Part[]; cut: boolean } {
  const terms = new Set(words.map(stem));
  const pieces = [...text.matchAll(/cve-\d{4}-\d{4,}|ghsa(?:-[0-9a-z]{4}){3}|\d+(?:[.-]\d+)+|[\p{L}\p{N}]+/giu)].filter((m) => terms.has(stem(m[0].toLowerCase())));
  const first = pieces[0]?.index ?? 0;
  const from = text.length <= size ? 0 : Math.max(0, Math.min(first - 80, text.length - size)), to = Math.min(text.length, from + size);
  const parts: Part[] = [];
  let at = from;
  for (const m of pieces) {
    if (m.index < at || m.index + m[0].length > to) continue;
    if (m.index > at) parts.push({ at, text: text.slice(at, m.index), found: false });
    parts.push({ at: m.index, text: m[0], found: true });
    at = m.index + m[0].length;
  }
  if (at < to) parts.push({ at, text: text.slice(at, to), found: false });
  return { parts, cut: from > 0 || to < text.length };
}
