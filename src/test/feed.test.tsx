import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const store = new Map<string, unknown>();
const off = { now: false };
vi.mock("@/lib/engine/store", () => ({
  readValue: async (key: string) => { if (off.now) throw new Error("off"); return structuredClone(store.get(key)); },
  writeValue: async (key: string, value: unknown) => { if (off.now) throw new Error("off"); store.set(key, structuredClone(value)); },
}));
vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/x">{children}</a> }));

import { NewsView } from "@/components/sil/NewsView";
import { TakeCard } from "@/components/sil/TakeCard";
import { newsCard } from "@/lib/sil.cards";
import { allRead, fileCard, bringBack, FEED_DAYS, keep, letGo, putAway, takeIn, trimmed, type FeedItem } from "@/lib/sil.feed";
import { messageFor, NOTHING, remember } from "@/lib/sil.remember";
import { findingSchema } from "@/lib/sil.schema";

const base = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/early.json", "utf8")));
const [sample] = base.fixes ?? [];
if (!sample) throw new Error("no news in the fixture");
const five = [1, 2, 3, 4, 5].map((k) => ({ ...sample, id: `f:${k}`, record: `CVE-2026-1000${k}`, records: [`CVE-2026-1000${k}`], title: `Item ${k}`, level: "single" as const }));
const check = (run_id: string, fixes = five, gold = base.gold) => ({ ...base, run_id, final: true, observed_at: new Date().toISOString(), fixes, gold });
const isFeed = (value: unknown): value is FeedItem[] => Array.isArray(value);
const kept = (): FeedItem[] => { const value = store.get("feed:v1"); return isFeed(value) ? value : []; };
const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const titles = () => screen.queryAllByRole("heading", { level: 3 }).flatMap((h) => (h.textContent?.startsWith("Item") ? [h.textContent] : []));

const item = (key: string, days: number, more: Partial<FeedItem> = {}): FeedItem => ({ key, card: newsCard(five[0]!, ""), state: null, changes: [], kept: false, away: false, unread: false, at: new Date(Date.UTC(2026, 11, 27) - days * 86_400_000).toISOString(), ...more });

beforeEach(async () => { off.now = false; store.clear(); remember(NOTHING); await allRead(); });
afterEach(cleanup);

describe("the feed", () => {
  it("takes a check in once, and after that only what is new or changed", async () => {
    await takeIn(check("a", five, []), true);
    expect(kept()).toHaveLength(5);
    expect(kept().every((i) => i.unread)).toBe(true);
    expect(await takeIn(check("a", five, []), true)).toBeNull();
    await allRead();
    const again = await takeIn(check("b", five.map((n) => (n.id === "f:2" ? { ...n, rating: "Low (1.0)" } : n)), []), true);
    expect(again?.fresh.map((n) => n.id)).toEqual(["f:2"]);
    expect(kept()).toHaveLength(5);
    expect(kept().filter((i) => i.unread).map((i) => [i.key, i.state])).toEqual([["f:2", "changed"]]);
  });
  it("keeps a card when its news changes, and brings back one that was put away", async () => {
    await takeIn(check("a", five, []), false);
    await keep(newsCard(five[0]!, "2026-12-27"), "f:1");
    await putAway(newsCard(five[1]!, "2026-12-27"), "f:2");
    await takeIn(check("b", five, []), false);
    expect(kept().find((i) => i.key === "f:2")?.away).toBe(true);
    await takeIn(check("c", five.map((n) => ({ ...n, rating: "Low (1.0)" })), []), false);
    expect(kept().find((i) => i.key === "f:1")).toMatchObject({ kept: true, state: "changed" });
    expect(kept().find((i) => i.key === "f:2")?.away).toBe(false);
  });
  it("tells about a golden nugget without other news, and stays quiet for somebody with a list", () => {
    const gold = [{ title: "Found over the chain" }];
    expect(messageFor([], NOTHING, false, gold)?.body).toBe("Found over the chain");
    expect(messageFor([], { ...NOTHING, software: [{ name: "Forgejo", on: true, version: "" }] }, false, gold)).toBeNull();
  });
  it("lets old news go and never a card that was kept", () => {
    const all = [item("old", FEED_DAYS + 1), item("kept", 400, { kept: true }), item("now", 1), ...Array.from({ length: 150 }, (_, i) => item(`n${i}`, 2))];
    const left = trimmed(all, Date.UTC(2026, 11, 27));
    expect(left).toHaveLength(101);
    expect(left[0]?.key).toBe("now");
    expect(left.at(-1)?.key).toBe("kept");
  });
  it("retains more than 300 explicitly kept cards even when they are old", () => {
    const cards = Array.from({ length: 350 }, (_, i) => item(`saved-${i}`, 400 + i, { kept: true }));
    const current = item("today", 0);
    const left = trimmed([...cards, current], Date.UTC(2026, 11, 27));
    expect(left.filter((card) => card.kept)).toHaveLength(350);
    expect(left.map((card) => card.key)).toContain("saved-349");
  });
  it("loses nothing when two things happen at once, and one unreadable card does not cost the others", async () => {
    await Promise.all(five.map((n) => keep(newsCard(n, "2026-12-27"), n.id)));
    expect(kept()).toHaveLength(5);
    store.set("feed:v1", [...kept(), { broken: true }]);
    await letGo("f:1");
    expect(kept()).toHaveLength(5);
  });
  it("works until the page closes when storage is off", async () => {
    off.now = true;
    const c = newsCard(five[0]!, "2026-12-27");
    render(<TakeCard card={() => c} id="f:1" name="x" />);
    await flush();
    await choose(/^More ?: x$/, /^Keep/);
    await flush();
    expect(screen.getByText("Kept")).toBeTruthy();
    await letGo("f:1");
  });
});

async function choose(menu: RegExp, item: RegExp) {
  fireEvent.keyDown(screen.getByRole("button", { name: menu }), { key: "Enter" });
  fireEvent.click(await screen.findByRole("menuitem", { name: item }));
}

describe("putting a card away", () => {
  it("puts it away, and the next one takes its place", async () => {
    const finding = check("a", five, []);
    remember({ marks: { run: "a", of: {} } });
    render(<NewsView finding={finding} />);
    await flush();
    expect(titles().slice(0, 3)).toEqual(["Item 1", "Item 2", "Item 3"]);
    await choose(/^More ?: CVE-2026-10001$/, /^Put away/);
    await flush();
    expect(titles().slice(0, 3)).toEqual(["Item 2", "Item 3", "Item 4"]);
    expect(screen.getByText("Put away (1)")).toBeTruthy();
    await act(() => bringBack("f:1"));
    expect(titles()[0]).toBe("Item 1");
  });
  it("hides nothing in a result that somebody asked for", async () => {
    await putAway(newsCard(five[0]!, ""), "f:1");
    remember({ marks: { run: "other", of: {} } });
    render(<NewsView finding={check("one", five, [])} />);
    await flush();
    expect(titles()[0]).toBe("Item 1");
    expect(screen.queryByText("Put away (1)")).toBeNull();
  });
});

it("keeps a collection on a refreshed card and releases it with the card", async () => {
  const n = five[0]!;
  await keep(newsCard(n, "2026-12-27"), n.id);
  await fileCard(n.id, "School");
  expect(kept()[0]?.collection).toBe("School");
  await takeIn(check("collection", [n]), false);
  expect(kept().find(row => row.key === n.id)?.collection).toBe("School");
  await letGo(n.id);
  expect(kept().find(row => row.key === n.id)?.collection).toBeFalsy();
});
