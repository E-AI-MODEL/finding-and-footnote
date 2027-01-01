// The feed of this device: what a check brought in, and every card that the visitor kept. A card from any function fits, because all
// of them share one form (sil.card.ts). It lives in this browser only. A result itself goes after three days; a card that was kept stays.
import { useSyncExternalStore } from "react";
import { z } from "zod";

import { readValue, writeValue } from "./engine/store";
import type { Card } from "./sil.card";
import { goldCard, newsCard } from "./sil.cards";
import type { Gold } from "./sil.gold";
import { remembered, settleNews } from "./sil.remember";
import type { Finding } from "./sil.schema";

const KEY = "feed:v1";
export const FEED_DAYS = 30;
const MAX_NEWS = 100;
const line = z.string().max(8000);
const cardSchema = z.object({
  tag: line, day: line, title: line, records: z.array(z.object({ name: line, value: line, state: z.enum(["same", "differs", "unseen"]) })).max(8).readonly().nullable(),
  rating: line.nullable().optional(), rows: z.array(z.object({ label: line, lines: z.array(line).max(200) })).max(60), links: z.array(line).max(200),
  limit: line.nullable(), about: line.nullable(), check: line.nullable(), at: line, own: z.boolean(),
});
const itemSchema = z.object({
  collection: z.string().max(50).optional(),
  key: line, card: cardSchema, state: z.enum(["new", "changed"]).nullable(), changes: z.array(line).max(16), kept: z.boolean(),
  /** Put away with the cross: out of sight until something about it changes. When it was also kept, it stays under Kept. */
  away: z.boolean(),
  /** Came in by itself and was not looked at yet. */
  unread: z.boolean(),
  /** When it came in, or when it was kept. */
  at: z.string().max(40),
});
export type FeedItem = z.infer<typeof itemSchema>;

const NONE: FeedItem[] = [];
let now: FeedItem[] = NONE;
let loaded = false;
let queue: Promise<void> = Promise.resolve();
const listeners = new Set<() => void>();

const tell = () => { for (const listener of listeners) listener(); };

async function stored(): Promise<FeedItem[] | null> {
  try {
    const raw = await readValue(KEY);
    // One card that cannot be read does not cost the others.
    return Array.isArray(raw) ? raw.flatMap((item: unknown) => { const parsed = itemSchema.safeParse(item); return parsed.success ? [parsed.data] : []; }) : [];
  } catch {
    return null;      // storage is off: the feed holds until the page closes
  }
}

/** What was kept stays. The rest goes after thirty days, and the oldest goes first when there is much. */
export function trimmed(items: FeedItem[], at: number): FeedItem[] {
  const count = { away: 0, news: 0 };
  return items.toSorted((a, b) => b.at.localeCompare(a.at)).filter((item) => {
    const kind = item.kept ? "kept" : item.away ? "away" : "news";
    if (kind === "kept") return true;
    if (at - Date.parse(item.at) >= FEED_DAYS * 86_400_000) return false;
    count[kind] += 1;
    return count[kind] <= MAX_NEWS;
  });
}

/** One change after the other, each on what is stored now, so that another tab loses nothing. */
function change(make: (items: FeedItem[]) => FeedItem[]): Promise<void> {
  const before = queue;
  async function run() {
    await before;
    now = trimmed(make((await stored()) ?? now), Date.now());
    loaded = true;
    tell();
    try { await writeValue(KEY, now); } catch { /* storage is off or full: the feed holds until the page closes */ }
  }
  queue = run();
  return queue;
}

/** Reads after the changes that are still on their way, so that none of them is undone on the page. */
async function load() {
  await queue;
  now = trimmed((await stored()) ?? now, Date.now());
  loaded = true;
  tell();
}
const again = () => { if (document.visibilityState === "visible") void load(); };

function subscribe(listener: () => void) {
  if (listeners.size === 0) document.addEventListener("visibilitychange", again);
  listeners.add(listener);
  if (!loaded) void load();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) document.removeEventListener("visibilitychange", again);
  };
}
export const useFeed = (): FeedItem[] => useSyncExternalStore(subscribe, () => now, () => NONE);

/** A card is the same card when it says the same thing about the same record. News has an ID that stays when its facts change. */
export const keyOf = (card: Card, id?: string): string => id ?? [card.tag, card.about ?? "", card.title].join("|");

const plain = (card: Card): FeedItem["card"] => ({ ...card, records: card.records ? card.records.map(({ name, value, state }) => ({ name, value, state })) : null });

const set = (card: Card, id: string | undefined, patch: Partial<Pick<FeedItem, "kept" | "away">>): Promise<void> => change((items) => {
  const key = keyOf(card, id);
  const had = items.find((item) => item.key === key) ?? { key, card: plain(card), state: null, changes: [], kept: false, away: false, unread: false, at: new Date().toISOString() };
  return [{ ...had, ...patch, unread: false }, ...items.filter((other) => other.key !== key)];
});
export const keep = (card: Card, id?: string): Promise<void> => set(card, id, { kept: true });
export const putAway = (card: Card, id?: string): Promise<void> => set(card, id, { away: true });
export const fileCard = (key: string, collection: string): Promise<void> => change(items => items.map(item =>
  item.key === key && item.kept ? { ...item, collection: collection.trim().slice(0, 50) } : item));
export const letGo = (key: string): Promise<void> => change((items) => items.map((item) => (item.key === key ? { ...item, kept: false, collection: "" } : item)));
export const bringBack = (key: string): Promise<void> => change((items) => items.map((item) => (item.key === key ? { ...item, away: false } : item)));
export const allRead = (): Promise<void> => (loaded && !now.some((item) => item.unread) ? Promise.resolve() : change((items) => items.map((item) => (item.unread ? { ...item, unread: false } : item))));

/** Takes a finished check of Nuggets in, once: only what is new or changed, and golden nuggets that are not in the feed yet. */
export async function takeIn(finding: Finding, byItself: boolean) {
  const settled = settleNews(finding);
  if (!settled) return null;
  const { fresh, first } = settled;
  const of = remembered().marks?.of ?? {};
  let gold: Gold[] = [];
  await change((items) => {
    const had = new Map(items.map((item) => [item.key, item]));
    const item = (key: string, card: Card, state: FeedItem["state"], changes: string[]): FeedItem => ({ key, card: plain(card), state, changes, kept: had.get(key)?.kept ?? false, collection: had.get(key)?.collection ?? "", away: false, unread: byItself, at: finding.observed_at });
    const found = (finding.gold ?? []).filter((n) => !had.has(n.id));
    gold = found;
    const added = [
      ...found.map((n) => item(n.id, goldCard(finding, n, finding.observed_at), first ? null : "new", [])),
      ...fresh.map((n) => { const mark = of[n.id]; return item(n.id, newsCard(n, finding.observed_at), mark && mark.state !== "known" ? mark.state : null, mark?.changes ?? []); }),
    ];
    return [...added, ...items.filter((other) => !added.some((a) => a.key === other.key))];
  });
  return { fresh, first, gold };
}
