// What this device remembers: the visitor's own software first, looking by itself, and one notification. Nothing of it leaves the device.
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { Remember } from "@/components/sil/Remember";
import { findingForAssistant } from "@/lib/sil.handoff";
import { notifyState } from "@/lib/sil.notify";
import { matchesIn } from "@/lib/sil.mine";
import type { News } from "@/lib/sil.news";
import { addSeen, isDue, messageFor, NOTHING, QUICK, remember, remembered, setSoftware, unreadText } from "@/lib/sil.remember";
import { findingToExport, findingToMarkdown } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import rawEarly from "./fixtures/early.json";
import raw from "./fixtures/news.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a>, useRouterState: () => false }));
const finding = findingSchema.parse(raw);
const first = finding.fixes?.[0];
if (!first) throw new Error("no news");
const item = (id: string, names: string[], level: News["level"] = "single", use: string | null = names[0] ?? null): News => ({ ...first, id, names, use, level, title: `Title ${id}` });
const on = (...names: string[]) => names.map((name) => ({ name, on: true }));
const HOUR = 3600_000;
const none = NOTHING.packages;
const mineIn = (n: News, software: ReturnType<typeof on>) => matchesIn(n, { software, packages: none }).map((m) => m.name);

beforeEach(() => { act(() => { window.localStorage.clear(); remember(NOTHING); }); });

describe("whether news is about your software", () => {
  it("needs every word of the name in one name that the record gives", () => {
    const n = item("f:1", ["Microsoft Microsoft Exchange Server 2019", "Cisco Cisco IOS XE Software"]);
    expect(mineIn(n, on("microsoft exchange", "Cisco", "Apple iOS", "Exchange Online", "Change"))).toEqual(["microsoft exchange", "Cisco"]);
    expect(mineIn(item("f:2", ["nodejs node"]), on("Node.js"))).toEqual(["Node.js"]);
    expect(mineIn(item("f:3", ["mailerlite MailerLite WordPress"]), on("Word Press"))).toEqual(["Word Press"]);
  });
  it("leaves out what is switched off, and says nothing about files without names", () => {
    expect(mineIn(item("f:1", ["Cisco IOS"]), [{ name: "Cisco", on: false }])).toEqual([]);
    expect(mineIn({ ...first, names: undefined }, on("Apache"))).toEqual([]);
  });
  it("knows the software of real items, and the short name on the button is found again", () => {
    const all = [...(finding.fixes ?? []), ...(findingSchema.parse(rawEarly).fixes ?? [])];
    expect(mineIn(first, on("Apache"))).toEqual(["Apache"]);
    for (const n of all) if (n.use) expect(mineIn(n, on(n.use))).toEqual([n.use]);
    expect(all.some((n) => n.use)).toBe(true);
  });
});

describe("the list", () => {
  it("switches on and off, keeps one entry per name, and stays on this device", () => {
    expect(setSoftware("  Zimbra ", true)).toBe(true);
    expect(setSoftware("zimbra", false)).toBe(true);
    expect(remembered().software).toEqual([{ name: "Zimbra", on: false }]);
    expect(JSON.parse(window.localStorage.getItem("sil-remember") ?? "null").software).toEqual([{ name: "Zimbra", on: false }]);
    expect(setSoftware(" !! ", true)).toBe(false);
    for (let k = 0; k < 60; k += 1) setSoftware(`Product ${k}`, true);
    expect(remembered().software).toHaveLength(40);
  });
  it("is in no report and no export", () => {
    setSoftware("Zebrasoft", true);
    for (const text of [findingToMarkdown(finding), findingForAssistant(finding), JSON.stringify(findingToExport(finding))]) expect(text).not.toContain("Zebrasoft");
    for (const file of ["src/lib/sil.engine.ts", "src/lib/engine/engine.worker.ts", "src/lib/deep-search.server.ts"]) expect(readFileSync(file, "utf8")).not.toContain("sil.remember");
  });
  it("goes on without storage", () => {
    const blocked = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("off"); });
    expect(remember({ every: 24 })).toBe(false);
    expect(remembered().every).toBe(24);
    blocked.mockRestore();
  });
});

const mark = (state: "new" | "changed" | "known", changes: string[] = []) => ({ state, first: "2026-12-25T08:00:00Z", changes });

describe("the news with a list", () => {
  const items = [item("f:1", ["Forgejo Forgejo"], "alert"), item("f:2", ["Cisco Cisco IOS"]), item("f:3", ["Zimbra Zimbra"])];
  it("is the same as before without one", () => {
    render(<NewsView finding={{ fixes: items }} />);
    expect(screen.queryByRole("region", { name: "About your software" })).toBeNull();
    expect(screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["Title f:1", "Title f:2", "Title f:3"]);
  });
  it("puts yours on top, and leaves the rest and the high alert in place", () => {
    setSoftware("Cisco", true);
    render(<NewsView finding={{ fixes: items }} />);
    const mine = screen.getByRole("region", { name: "About your software" });
    expect(within(mine).getByText("1 of these 3 is about software you use.")).toBeTruthy();
    expect(within(mine).getByText("You use Cisco")).toBeTruthy();
    expect(screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["Title f:2", "Title f:1", "Title f:3"]);
    expect(screen.getByRole("alert", { name: "High alert" })).toBeTruthy();
  });
  it("adds from a card without moving the card that somebody reads", () => {
    render(<NewsView finding={{ fixes: items }} />);
    fireEvent.click(screen.getByRole("button", { name: /^I use this ?: Zimbra Zimbra$/ }));
    expect(remembered().software).toEqual([{ name: "Zimbra Zimbra", on: true }]);
    expect(screen.getByText("You use Zimbra Zimbra")).toBeTruthy();
    expect(screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["Title f:1", "Title f:2", "Title f:3"]);
  });
  it("tells new, changed and seen before apart, in that result only, and puts what was seen last", () => {
    remember({ marks: { run: "a", of: { "f:1": mark("known"), "f:2": mark("new"), "f:3": mark("changed", ["CISA's list: was “Does not have it”, is now “Has it”."]) } } });
    const { rerender } = render(<NewsView finding={{ fixes: items.map((n) => ({ ...n, level: "single" as const })), run_id: "a" }} />);
    expect(screen.getByText("1 new, 1 changed, 1 seen before, compared with earlier checks on this device.")).toBeTruthy();
    expect(screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["Title f:2", "Title f:3", "Title f:1"]);
    expect(screen.getByText("CISA's list: was “Does not have it”, is now “Has it”.")).toBeTruthy();
    expect(screen.getByText("· Seen before", { exact: false })).toBeTruthy();
    rerender(<NewsView finding={{ fixes: items, run_id: "b" }} />);
    expect(screen.queryByText("· New", { exact: false })).toBeNull();
  });
});

describe("looking by itself", () => {
  it("is off until somebody chooses it", () => {
    expect(NOTHING.every).toBe(0);
    expect(isDue({ every: 0, tried: null }, null, 1e12)).toBe(false);
  });
  it("counts from the newest news, whoever asked for it, and waits an hour after a failure", () => {
    const now = 1e12;
    expect(isDue({ every: 24, tried: null }, null, now)).toBe(true);
    expect(isDue({ every: 24, tried: null }, now - 23 * HOUR, now)).toBe(false);
    expect(isDue({ every: 12, tried: null }, now - 12 * HOUR, now)).toBe(true);
    expect(isDue({ every: 12, tried: now - HOUR / 2 }, null, now)).toBe(false);
    expect(isDue({ every: 12, tried: now - HOUR }, null, now)).toBe(true);
  });
  it("tells only about your software and high alerts, or about everything when there is no list", () => {
    const fresh = [item("f:1", ["Forgejo Forgejo"]), item("f:2", ["Cisco IOS"]), item("f:3", ["Zimbra"], "alert")];
    expect(messageFor(fresh, { software: on("Cisco"), packages: none })).toEqual({ title: "New about your software", body: "Title f:2 And 1 more." });
    expect(messageFor(fresh, { software: on("Nginx"), packages: none })).toEqual({ title: "New high alert", body: "Title f:3" });
    expect(messageFor(fresh.slice(0, 1), { software: on("Nginx"), packages: none })).toBeNull();
    expect(messageFor(fresh, { software: [], packages: none })).toEqual({ title: "New security news", body: "Title f:1 And 2 more." });
    expect(messageFor(fresh, { software: [], packages: none }, true)?.title).toBe("Security news");
    expect(messageFor([], { software: [], packages: none })).toBeNull();
  });
  it("remembers what was seen, the newest first and not without end", () => {
    expect(addSeen(["a", "b"], ["b", "c"])).toEqual(["b", "c", "a"]);
    expect(addSeen(Array.from({ length: 400 }, (_, k) => `s${k}`), ["x"])).toHaveLength(400);
    expect(unreadText({ total: 3, mine: 1, first: false })).toBe("3 new or changed since the last time, 1 about your software.");
    expect(unreadText({ total: 11, mine: 0, first: true })).toBe("11 news items.");
  });
});

describe("the card Remember", () => {
  it("sums up what is on, and only offers notifications when it looks by itself", () => {
    render(<Remember />);
    expect(screen.getByText("Switch on what you use, and see that news first.")).toBeTruthy();
    fireEvent.click(screen.getByRole("switch", { name: "Cisco", hidden: true }));
    expect(screen.queryByRole("switch", { name: "Notify me in this browser", hidden: true })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Every day", hidden: true }));
    expect(screen.getByText("Cisco · checks every day")).toBeTruthy();
    expect(screen.getByRole("switch", { name: "Notify me in this browser", hidden: true })).toBeTruthy();
    expect(screen.getAllByRole("switch", { hidden: true })).toHaveLength(QUICK.length + 1);
  });
  it("says why when this browser has no notifications", () => {
    expect(notifyState()).toBe("none");
    remember({ every: 24 });
    render(<Remember />);
    expect(screen.getByText(/This browser can’t show notifications/)).toBeTruthy();
  });
  it("has a service worker that keeps nothing and touches no request", () => {
    const code = readFileSync("public/sw.js", "utf8");
    expect(code).not.toMatch(/"fetch"|caches|importScripts|indexedDB/);
  });
});
