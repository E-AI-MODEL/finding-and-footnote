// What this device remembers for its visitor: which software they use, and whether to look for news by itself.
// No account and no profile. The list is only held against the news here: it is never sent and never part of a report.
import { useSyncExternalStore } from "react";
import { z } from "zod";

import { compareNews, knownSchema, markSchema } from "./sil.known";
import { matchesIn, placeOf, words } from "./sil.mine";
import type { News } from "./sil.news";
import { MAX_PACKAGES } from "./sil.packages";

export const QUICK = ["WordPress", "Windows", "Microsoft Exchange", "Microsoft Office", "Linux", "Cisco", "Fortinet", "Apache", "Oracle", "Google Chrome", "Apple iOS", "Android"] as const;
/** The news looks back three days, so a longer pause than this would leave holes. */
export const EVERY = [[0, "Off"], [12, "Every 12 hours"], [24, "Every day"]] as const;

const HOUR = 3600_000;
const KEY = "sil-remember";
const MAX_SOFTWARE = 40;
const MAX_SEEN = 400;
const name = z.string().min(2).max(80);
const version = z.string().min(1).max(60);
const schema = z.object({
  software: z.array(z.object({ name, on: z.boolean(), version: version.optional() })).max(MAX_SOFTWARE),
  /** The packages from a file that the visitor opened. Absent before 26 December 2026. */
  packages: z.object({ file: z.string().max(200), list: z.array(z.object({ name: z.string().min(1).max(200), version: version.nullable(), from: z.string().max(20).nullable() })).max(MAX_PACKAGES) }).default({ file: "", list: [] }),
  every: z.union([z.literal(0), z.literal(12), z.literal(24)]),
  notify: z.boolean(),
  /** When this device last tried by itself, so that a source that is down is not asked every minute. */
  tried: z.number().nullable(),
  /** The search that this device started by itself, until its news is read. */
  auto: z.string().nullable(),
  seen: z.array(z.string().max(40)).max(MAX_SEEN),
  /** What was said about them, so that a change is news too. Absent before 27 December 2026. */
  known: z.array(knownSchema).max(200).default([]),
  /** What was new, changed or seen before in the newest result. It stays the same while somebody reads. */
  marks: z.object({ run: z.string(), of: z.record(z.string(), markSchema) }).nullable().default(null),
  /** The line under the menu, until the visitor opens the news. */
  unread: z.object({ total: z.number().int(), mine: z.number().int(), first: z.boolean() }).nullable(),
});
export type Remembered = z.infer<typeof schema>;

export const NOTHING: Remembered = { software: [], packages: { file: "", list: [] }, every: 0, notify: false, tried: null, auto: null, seen: [], known: [], marks: null, unread: null };

let now: Remembered | null = null;
const listeners = new Set<() => void>();

function load(): Remembered {
  try {
    const parsed = schema.safeParse(JSON.parse(window.localStorage.getItem(KEY) ?? "null"));
    return parsed.success ? parsed.data : NOTHING;
  } catch {
    return NOTHING;      // storage is off: it is remembered until the page closes
  }
}

export const remembered = (): Remembered => (now ??= load());

/** False when this browser keeps nothing. The choice then holds until the page closes. */
export function remember(change: Partial<Remembered>): boolean {
  now = { ...remembered(), ...change };
  let kept = true;
  try {
    window.localStorage.setItem(KEY, JSON.stringify(now));
  } catch {
    kept = false;
  }
  for (const tell of listeners) tell();
  return kept;
}

function onOtherTab(event: StorageEvent) {
  if (event.key !== KEY && event.key !== null) return;
  now = load();
  for (const tell of listeners) tell();
}

function subscribe(tell: () => void) {
  if (listeners.size === 0) window.addEventListener("storage", onOtherTab);
  listeners.add(tell);
  return () => {
    listeners.delete(tell);
    if (listeners.size === 0) window.removeEventListener("storage", onOtherTab);
  };
}

const empty = () => NOTHING;
export const useRemembered = (): Remembered => useSyncExternalStore(subscribe, remembered, empty);

const same = (a: string, b: string) => words(a).join(" ") === words(b).join(" ");
/** "ActiveMQ 6.2.3" is a name with a version. "Windows 11" is a name: a version has a point in it. */
const WITH = /^(.*\S)\s+v?(\d+(?:\.\d+)+[\w.+-]*)$/;

/** Switches one name on or off, with its version when that was typed too. A name that is new is added. False when there is nothing to remember or the list is full. */
export function setSoftware(typed: string, on: boolean): boolean {
  const said = typed.trim().replace(/\s+/g, " ");
  const parts = WITH.exec(said);
  const checked = name.safeParse(parts?.[1] ?? said);
  const given = parts?.[2] ? { version: parts[2].slice(0, 60) } : {};
  const { software } = remembered();
  if (!checked.success || words(checked.data).length === 0) return false;
  const known = software.some((s) => same(s.name, checked.data));
  if (!known && software.length >= MAX_SOFTWARE) return false;
  remember({ software: known ? software.map((s) => (same(s.name, checked.data) ? { ...s, on, ...given } : s)) : [...software, { name: checked.data, on, ...given }] });
  return true;
}

/** The version that the visitor runs. An empty one is taken away. */
export function setVersion(software: string, typed: string): void {
  const checked = version.safeParse(typed.trim().replace(/^v(?=\d)/i, ""));
  remember({ software: remembered().software.map((s) => (same(s.name, software) ? { name: s.name, on: s.on, ...(checked.success ? { version: checked.data } : {}) } : s)) });
}

export const versionOf = (list: Remembered["software"], software: string) => list.find((s) => same(s.name, software))?.version;
export const isOn = (list: Remembered["software"], software: string) => list.some((s) => s.on && same(s.name, software));

/** Whether to look now. `last` is when the newest search on this device started, whoever started it. */
export function isDue(kept: Pick<Remembered, "every" | "tried">, last: number | null, at: number): boolean {
  if (kept.every === 0) return false;
  if (kept.tried !== null && at >= kept.tried && at - kept.tried < HOUR) return false;
  return last === null || at < last || at - last >= kept.every * HOUR;
}

export const addSeen = (seen: string[], ids: string[]) => [...new Set([...ids, ...seen])].slice(0, MAX_SEEN);

/** Holds a finished result against what this device saw, once per result. A run that was cut short changes nothing here. The first result has
 * nothing to be compared with, so it gets no marks. Returns the items that are new or changed; the page and the notification both use this. */
export function settleNews(finding: { run_id: string; final: boolean; observed_at: string; fixes?: News[] | undefined }): { fresh: News[]; first: boolean } | null {
  const kept = remembered();
  if (!finding.final || kept.marks?.run === finding.run_id) return null;
  const news = finding.fixes ?? [];
  const first = kept.seen.length === 0 && kept.known.length === 0;
  const { marks, known } = compareNews(news, kept.known, kept.seen, finding.observed_at);
  remember({ known, seen: addSeen(kept.seen, news.map((n) => n.id)), marks: { run: finding.run_id, of: first ? {} : marks } });
  return { fresh: first ? news : news.filter((n) => marks[n.id]?.state !== "known"), first };
}

export type Message = { title: string; body: string };

/** The notification: only about the visitor's own software and high alerts once they have a list, otherwise about everything new. */
export function messageFor(fresh: News[], kept: Pick<Remembered, "software" | "packages">, first = false, gold: { title: string }[] = []): Message | null {
  const found = fresh.map((n) => ({ n, matches: matchesIn(n, kept) })).filter(({ matches }) => matches.length > 0).toSorted((a, b) => placeOf(a.matches) - placeOf(b.matches));
  const mine = found.map(({ n }) => n);
  const hit = found.some(({ matches }) => matches.some((m) => m.answer === "affected"));
  const has = kept.software.some((s) => s.on) || kept.packages.list.length > 0;
  const rest = fresh.filter((n) => !mine.includes(n) && (n.level === "alert" || !has));
  const [top, ...more] = [...mine, ...rest];
  // A golden nugget by itself is told to somebody without a list. With a list it waits in the feed.
  if (!top) return gold[0] && !has ? { title: "New golden nugget", body: gold[0].title } : null;
  const [seen, title] = hit ? ["Your version is listed as affected", "Your version is listed as affected"] : mine.length > 0 ? ["News about your software", "New about your software"] : top.level === "alert" ? ["High alert", "New high alert"] : ["Security news", "New security news"];
  return { title: first ? seen : title, body: `${top.title}${more.length > 0 ? ` And ${more.length} more.` : ""}` };
}

/** The first time there is nothing to compare with, so nothing is called new then. */
export const unreadText = ({ total, mine, first }: { total: number; mine: number; first: boolean }) => `${first ? `${total} news ${total === 1 ? "item" : "items"}` : `${total} new or changed since the last time`}${mine > 0 ? `, ${mine} about your software` : ""}.`;
