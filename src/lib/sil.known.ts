// What this device has seen before. The subject of an item keeps its ID; what is said about it can change. Both are kept, on this device only.
import { z } from "zod";

import type { News } from "./sil.news";

const MAX_KNOWN = 200;
const text = z.string().max(400);
const fact = z.object({ name: text, value: text });
export const knownSchema = z.object({ id: z.string().max(40), kind: z.string().max(20), records: z.array(z.string().max(40)).max(60), facts: z.array(fact).max(12), said: z.array(text).max(8), first: z.string().max(40) });
export const markSchema = z.object({ state: z.enum(["new", "changed", "known"]), first: z.string().max(40), changes: z.array(z.string().max(900)).max(16) });
export type Known = z.infer<typeof knownSchema>;
export type Mark = z.infer<typeof markSchema>;

/** The facts of an item: the drawing on top of the card and the severity. A place that was not read says nothing, so it is left out. The wording, the count of mentions and the time of reading are no facts. */
const factsOf = (n: News) => [...(n.trail ?? []).filter((t) => t.state !== "unseen").map(({ name, value }) => ({ name, value })), ...(n.rating ? [{ name: "Severity", value: n.rating }] : [])].map((f) => ({ name: f.name.slice(0, 400), value: f.value.slice(0, 400) })).slice(0, 12);
const listed = (n: News) => (n.records ?? [n.record]).slice(0, 60);
/** Use the latest card containing each record, not an older card with a familiar ID. A grouping can
 * change the presentation without changing the facts. Conflicting prior values are not a baseline. */
function previousFacts(parts: Known[]): Known["facts"] {
  const values = parts.flatMap((part) => part.facts);
  return values.filter((f, index) => values.findIndex((v) => v.name === f.name) === index &&
    values.filter((v) => v.name === f.name).every((v) => v.value === f.value));
}
const newlyKnown = new Set(["Fixed now", "Severity"]);
const many = (items: string[]) => (items.length > 3 ? `${items.slice(0, 3).join(", ")} and ${items.length - 3} more` : items.join(" and "));

/** Holds the news against what was seen. Returns a mark for every item, and what to remember from now on.
 * `seen` holds IDs from before the facts were kept: those are known, without a day. */
export function compareNews(news: News[], known: Known[], seen: string[], at: string): { marks: Record<string, Mark>; known: Known[] } {
  const marks: Record<string, Mark> = {};
  const now = news.map((n): Known => {
    const facts = factsOf(n);
    const said = [...new Set(n.confirmed.map((c) => c.publisher.slice(0, 400)))].slice(0, 8);
    const records = listed(n);
    // Records that are told together today and apart tomorrow are still the same news.
    const same = known.find((k) => k.id === n.id);
    const parts = [...new Set(records.flatMap((record) => {
      const part = known.find((k) => k.kind === n.kind && k.records.includes(record));
      return part ? [part] : [];
    }))];
    if (parts.length === 0 && same) parts.push(same);
    const had = new Set(parts.flatMap((k) => k.records));
    const added = records.filter((r) => !had.has(r));
    if (parts.length === 0 || (!same && added.length > 0)) {
      marks[n.id] = { state: seen.includes(n.id) ? "known" : "new", first: at, changes: [] };
      return { id: n.id, kind: n.kind, records, facts, said, first: at };
    }
    const first = parts.map((k) => k.first).toSorted()[0] ?? at;
    const before = previousFacts(parts);
    const publishers = [...new Set(parts.flatMap((part) => part.said))];
    const changes = [
      ...facts.flatMap((f) => { const was = before.find((b) => b.name === f.name); if (was && was.value !== f.value) return [`${f.name}: was “${was.value}”, is now “${f.value}”.`];
        // Report newly supplied fixed versions/ratings, not a source that failed to answer.
        if (!was && newlyKnown.has(f.name) && !parts.some((part) => part.facts.some((b) => b.name === f.name))) return [`${f.name}: now “${f.value}”.`];
        return []; }),
      ...(added.length > 0 ? [`Also about ${many(added)}.`] : []),
      ...said.filter((p) => !publishers.includes(p)).map((p) => `Now also in ${p}.`),
    ];
    marks[n.id] = { state: changes.length > 0 ? "changed" : "known", first, changes: changes.slice(0, 16) };
    // What was not read this time keeps the value that was read before.
    return { id: n.id, kind: n.kind, records, facts: [...facts, ...before.filter((b) => !facts.some((f) => f.name === b.name))].slice(0, 12), said: [...new Set([...said, ...publishers])].slice(0, 8), first };
  });
  // Do not apply a new card’s facts to a record that was dropped from the group.
  // Keep the older snapshot for those records until they are read again or memory expires.
  const history = known.flatMap((k) => {
    const current = now.find((n) => n.id === k.id);
    if (!current) return [k];
    const records = k.records.filter((record) => !current.records.includes(record));
    return records.length > 0 ? [{ ...k, records }] : [];
  });
  return { marks, known: [...now, ...history].slice(0, MAX_KNOWN) };
}

/** One line above the news: how much of it somebody has not seen yet. */
export function knownText(marks: Mark[]): string | null {
  const count = (state: Mark["state"]) => marks.filter((m) => m.state === state).length;
  const parts = [[count("new"), "new"], [count("changed"), "changed"], [count("known"), "seen before"]].filter(([n]) => n !== 0).map(([n, word]) => `${n} ${word}`);
  if (parts.length === 0) return null;
  return count("new") + count("changed") === 0 ? "Nothing new since your last check. What you saw before still stands." : `${parts.join(", ")}, compared with earlier checks on this device.`;
}
