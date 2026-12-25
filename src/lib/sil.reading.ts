// Reads what a result already holds, so a person does not have to open the data for it: what changed inside a list, and
// where sources rate the same vulnerability differently. Fixed rules, no model and no score. The result itself, its JSON
// export and its evidence stay as they are; every line here points back to values that stand in it.
import type { Comparison, Finding } from "./sil.schema";
import { fieldLabel, publisherName } from "./sil.summary";

const several = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const names = (items: readonly string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1) ?? ""}`);
const cut = (text: string, max: number) => (text.length <= max ? text : `${text.slice(0, max - 1).trimEnd()}…`);

// ---------------------------------------------------------------- inside a list
const NOUN: Record<string, [string, string]> = {
  references: ["link", "links"], cwes: ["weakness type", "weakness types"], aliases: ["other number", "other numbers"],
  cna_affected: ["product entry", "product entries"], affected: ["product entry", "product entries"], affected_events: ["product entry", "product entries"],
  cpe_ranges: ["product entry", "product entries"], cpe_criteria: ["product entry", "product entries"],
};

function parsed(value: string): unknown[] | null {
  try {
    const found: unknown = JSON.parse(value);
    return Array.isArray(found) ? found : null;       // a value that was cut off does not parse, so it is never counted
  } catch {
    return null;
  }
}

const scalar = (value: unknown): value is string | number => typeof value === "string" || typeof value === "number";

/** The name of an entry apart from its details, such as a product apart from its versions. */
function entryName(item: unknown, field: string): string {
  if (field === "references" && typeof item === "string") return item.replace(/^[A-Z_]+ (?=https?:)/, "");
  if (field.startsWith("cpe_")) {
    const cpe = Array.isArray(item) ? item[0] : item;
    if (typeof cpe === "string" && cpe.startsWith("cpe:")) return cpe.split(":").slice(3, 5).join(" ").replaceAll("_", " ");
  }
  if (!Array.isArray(item)) return scalar(item) ? String(item) : JSON.stringify(item);
  const words = item.filter(scalar).map(String).filter(Boolean);
  return field === "affected" ? words.slice(0, 2).join(" ") : words.join(" · ");
}

export type ListChange = { before: number; after: number; added: string[]; removed: string[]; altered: string[]; text: string };

/** What came, went and stayed when one source changed a list. Null when it is no list, or not complete in the result. */
export function listChange(c: Pick<Comparison, "kind" | "field" | "panels">): ListChange | null {
  const old = c.panels[0], now = c.panels.at(-1);
  if (c.kind !== "revision" || !NOUN[c.field] || !old?.value_present || !now?.value_present) return null;
  const a = parsed(old.value), b = parsed(now.value);
  if (!a || !b) return null;
  const group = (items: unknown[]) => {
    const out = new Map<string, string[]>();
    for (const item of items) {
      const name = entryName(item, c.field);
      out.set(name, [...(out.get(name) ?? []), JSON.stringify(item)]);
    }
    return new Map([...out].map(([name, rows]) => [name, rows.toSorted().join("\n")]));
  };
  const was = group(a), is = group(b);
  const added = [...is.keys()].filter((k) => !was.has(k));
  const removed = [...was.keys()].filter((k) => !is.has(k));
  const altered = c.field === "references" ? [] : [...is.keys()].filter((k) => was.has(k) && was.get(k) !== is.get(k));
  const same = is.size - added.length - altered.length;
  const [one, many] = NOUN[c.field] ?? ["entry", "entries"];
  const parts = [
    ...(added.length > 0 ? [`${added.length} added`] : []), ...(removed.length > 0 ? [`${removed.length} no longer listed`] : []),
    ...(altered.length > 0 ? [`${altered.length} with other versions or status`] : []), ...(same > 0 ? [`${same} the same`] : []),
  ];
  if (added.length + removed.length + altered.length === 0) return null;
  const gone = c.field === "references" || removed.length === 0 ? "" : ` No longer listed: ${names(removed.slice(0, 2).map((n) => cut(n, 90)))}${removed.length > 2 ? ` and ${removed.length - 2} more` : ""}.`;
  return { before: was.size, after: is.size, added, removed, altered, text: `${several(is.size, one, many)} now, ${was.size} before: ${parts.join(", ")}.${gone}` };
}

/** The choices of CISA's assessment in words, such as "Exploitation: none". */
function assessment(value: string): string | null {
  const rows = parsed(value);
  if (!rows) return null;
  const said = rows.flatMap((row) => (Array.isArray(row) && Array.isArray(row[1]) ? row[1] : [])).filter((pair): pair is [string, string] => Array.isArray(pair) && scalar(pair[0]) && scalar(pair[1]));
  return said.length > 0 ? said.map(([key, level]) => `${key}: ${level}`).join(", ") : null;
}

/** Whether one letter was added, left out or replaced inside a long word. Never at the start, where a letter can turn the meaning around. */
function oneLetter(a: string, b: string): boolean {
  if (a === b || a.length < 6 || b.length < 6 || Math.abs(a.length - b.length) > 1 || !/^\p{L}+$/u.test(a + b)) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i += 1;
  if (i === 0) return false;
  const [x, y] = [a.slice(i), b.slice(i)];
  return x.slice(1) === y || y.slice(1) === x || x.slice(1) === y.slice(1);
}

const bare = (word: string) => word.replace(/^[("“']+|[)"”'.,;:]+$/g, "");

/** The words that differ between two versions of a text, when it is only a few and the rest stands still. */
export function wordChange(c: Pick<Comparison, "kind" | "panels">): { pairs: [string, string][]; spelling: boolean } | null {
  const old = c.panels[0], now = c.panels.at(-1);
  if (c.kind !== "revision" || !old?.value_present || !now?.value_present || /^[[{]/.test(old.value) || /^[[{]/.test(now.value) || old.value.endsWith("…") || now.value.endsWith("…")) return null;
  const a = old.value.trim().split(/\s+/), b = now.value.trim().split(/\s+/);
  if (a.length !== b.length || a.length < 2) return null;
  const pairs = a.flatMap((word, i): [string, string][] => (word === b[i] ? [] : [[word, b[i] ?? ""]]));
  if (pairs.length === 0 || pairs.length > 3) return null;
  return { pairs, spelling: pairs.every(([x, y]) => oneLetter(bare(x), bare(y))) };
}

/** One change in a sentence that says what is different, or null when only the raw values can show it. */
export function whatChanged(c: Comparison): string | null {
  const list = listChange(c);
  if (list) return list.text;
  const words = wordChange(c);
  if (words) return `${words.pairs.map(([a, b]) => `“${cut(a, 60)}” became “${cut(b, 60)}”`).join(", ")}.${words.spelling ? " That looks like a spelling correction." : ""}`;
  if (c.kind !== "revision" || c.field !== "adp_ssvc") return null;
  const old = assessment(c.panels[0]?.value ?? ""), now = assessment(c.panels.at(-1)?.value ?? "");
  return now ? `${old ? `Before: ${old}` : "There was no assessment before"}. Now: ${now}.` : null;
}

// ---------------------------------------------------------------- one vulnerability, several ratings
export const LEVEL: Record<string, number> = { critical: 4, important: 3, high: 3, moderate: 2, medium: 2, low: 1 };
type Evidence = Finding["evidence"][number];
type Said = { publisher: string; word: string; url: string };
export type Rating = { record: string; said: Said[]; text: string; reason: { publisher: string; text: string; url: string } | null };

const full = (e: Evidence) => e.value_full ?? e.recorded_value;

/** An advisory number by the CVE number that the sources give for it. */
export function cveOf(finding: Pick<Finding, "evidence" | "scope">): (record: string) => string {
  const known = new Map(finding.evidence.filter((e) => e.field === "cve_id" && /^CVE-\d{4}-\d{4,7}$/.test(full(e))).map((e) => [e.record, full(e)]));
  const own = [...new Set([...finding.scope.records, ...finding.scope.identifiers].filter((id) => id.startsWith("CVE-")))];
  const only = own.length === 1 && finding.scope.mode === "identifier" ? own[0] : undefined;
  return (record) => known.get(record) ?? (only && finding.scope.records.includes(record) ? only : record);
}

/** The newest value per publisher for each vulnerability. An archive copy of a source is that same source. */
function perSource(finding: Finding, wanted: (e: Evidence) => boolean): Map<string, Map<string, Evidence>> {
  const cve = cveOf(finding), out = new Map<string, Map<string, Evidence>>();
  for (const e of finding.evidence) {
    if (!wanted(e)) continue;
    const record = cve(e.record), publisher = publisherName(e.publisher);
    const rows = out.get(record) ?? new Map<string, Evidence>();
    const known = rows.get(publisher);
    if (!known || (e.version_at ?? "") > (known.version_at ?? "")) rows.set(publisher, e);
    out.set(record, rows);
  }
  return out;
}

/** The sentence in which a source explains its own rating, quoted as it stands. */
function reason(finding: Finding, record: string, said: Said): Rating["reason"] {
  const cve = cveOf(finding);
  for (const e of finding.evidence) {
    if (e.field !== "notes" || publisherName(e.publisher) !== said.publisher || cve(e.record) !== record) continue;
    const hits = full(e).split(/(?<=[.!?;])\s+(?=[A-Z])/).filter((s) => /\b(?:rated|rating|severity|priority)\b/i.test(s) && s.toLowerCase().includes(said.word.toLowerCase()) && /\b(?:because|due to|rather than|therefore)\b/i.test(s));
    const [first] = hits;
    if (first) return { publisher: said.publisher, text: cut(first.trim(), 360), url: said.url };
  }
  return null;
}

/** Where the sources' own severity words stand for different levels. Each source has its own scale, so this is no error. */
export function ratings(finding: Finding): Rating[] {
  const out: Rating[] = [];
  for (const [record, rows] of perSource(finding, (e) => e.field === "severity" && full(e).trim().toLowerCase() in LEVEL)) {
    const said = [...rows].map(([publisher, e]) => ({ publisher, word: full(e).trim().toLowerCase(), url: e.source_url })).toSorted((a, b) => (LEVEL[b.word] ?? 0) - (LEVEL[a.word] ?? 0) || a.publisher.localeCompare(b.publisher));
    if (new Set(said.map((s) => LEVEL[s.word])).size < 2) continue;
    const words = [...new Set(said.map((s) => s.word))];
    const text = words.map((word) => { const who = said.filter((s) => s.word === word).map((s) => s.publisher); return `${names(who)} ${who.length === 1 ? "says" : "say"} ${word}${word === "important" ? " (its word for high)" : ""}`; }).join("; ");
    out.push({ record, said, text: `${text}.`, reason: said.toReversed().map((s) => reason(finding, record, s)).find((r) => r !== null) ?? null });
  }
  return out.toSorted((a, b) => (LEVEL[b.said[0]?.word ?? ""] ?? 0) - (LEVEL[a.said[0]?.word ?? ""] ?? 0) || a.record.localeCompare(b.record));
}

const baseParts = (value: string) => (/^CVSS:3\.[01]\//.test(value) ? value.split("/").slice(1).filter((part) => /^(?:AV|AC|PR|UI|S|C|I|A):/.test(part)).toSorted().join("/") : "");

/** Two CVSS 3 values with the same base parts, where one source only adds temporal or environmental parts. */
export function sameBase(c: Pick<Comparison, "panels">): boolean {
  const all = c.panels.map((p) => baseParts(p.value));
  return all.length > 1 && all[0] !== "" && all[0]?.split("/").length === 8 && new Set(all).size === 1 && new Set(c.panels.map((p) => p.value)).size > 1;
}

export const ratingTitle = (r: Rating): string => `Sources rate ${r.record} differently.`;
export const changeTitle = (c: Comparison): string => `${publisherName(c.panels[0]?.publisher ?? "A source")} changed “${fieldLabel(c.field, c.field_label)}” of ${c.record}.`;
