import { beforeEach, describe, expect, it } from "vitest";

import { passagesOf } from "@/lib/sil.ask";
import { compareNews } from "@/lib/sil.known";
import { lastNews } from "@/lib/sil.latest";
import type { News } from "@/lib/sil.news";
import { newsExport } from "@/lib/sil.report";
import { NOTHING, remember, remembered, settleNews } from "@/lib/sil.remember";
import { findingSchema, type RunStatus } from "@/lib/sil.schema";
import raw from "./fixtures/early.json";

const finding = findingSchema.parse(raw);
const [first] = finding.fixes ?? [];
if (!first) throw new Error("The fixture holds no news");
const at = "2026-12-27T09:00:00Z";
const dot = (name: string, value: string, state: "same" | "differs" | "unseen" = "same") => ({ name, value, state });
const news = (change: Partial<News> = {}): News => ({ ...first, id: "f:1", kind: "attacked", record: "CVE-2030-1", records: ["CVE-2030-1"], rating: "High (8.1)", confirmed: [], trail: [dot("CVE record", "Used in attacks"), dot("CISA's list", "Does not have it", "differs")], ...change });
const run = (id: string, items: News[], final = true) => ({ run_id: id, final, observed_at: at, fixes: items });
const after = (before: News[], now: News[]) => compareNews(now, compareNews(before, [], [], "2026-12-25T09:00:00Z").known, [], at).marks;

describe("what was seen before", () => {
  beforeEach(() => remember({ ...NOTHING }));

  it("calls the same facts known, whatever the wording, the count of mentions or the order", () => {
    const other = news({ id: "f:2", record: "CVE-2030-2", records: ["CVE-2030-2"] });
    const marks = after([news(), other], [other, news({ title: "Said in another way", happened: "x", heard: "Named 900 times." })]);
    expect(Object.values(marks).map((m) => [m.state, m.first, m.changes])).toEqual([["known", "2026-12-25T09:00:00Z", []], ["known", "2026-12-25T09:00:00Z", []]]);
  });

  it("names both values when a fact changed, and keeps the first day", () => {
    const [mark] = Object.values(after([news()], [news({ rating: "Critical (9.8)", trail: [dot("CVE record", "Used in attacks"), dot("CISA's list", "Has it")], confirmed: [{ publisher: "CISA KEV feed", text: "x", url: "", sha256: "a".repeat(64), file: null }] })]));
    expect(mark).toEqual({ state: "changed", first: "2026-12-25T09:00:00Z", changes: ["CISA's list: was “Does not have it”, is now “Has it”.", "Severity: was “High (8.1)”, is now “Critical (9.8)”.", "Now also in CISA KEV feed."] });
  });

  it("does not take a source that did not answer for a change, and compares again with what it said last", () => {
    const silent = news({ trail: [dot("CVE record", "Used in attacks"), dot("CISA's list", "Not read", "unseen")] });
    const one = compareNews([news()], [], [], at).known;
    const two = compareNews([silent], one, [], at);
    expect(two.marks["f:1"]?.state).toBe("known");
    expect(compareNews([news({ trail: [dot("CVE record", "Used in attacks"), dot("CISA's list", "Has it")] })], two.known, [], at).marks["f:1"]?.state).toBe("changed");
  });

  it("does not call records new that were only grouped in another way, and does name a record that joined", () => {
    const apart = [news(), news({ id: "f:2", record: "CVE-2030-2", records: ["CVE-2030-2"] })];
    expect(after(apart, [news({ id: "f:9", records: ["CVE-2030-1", "CVE-2030-2"] })])["f:9"]?.state).toBe("known");
    expect(after(apart, [news({ records: ["CVE-2030-1", "CVE-2030-3"] })])["f:1"]?.changes).toEqual(["Also about CVE-2030-3."]);
  });

  it("reports newly supplied fixed version and severity, but not a missing source", () => {
    const before = news({ rating: null, trail: [dot("CVE record", "Used in attacks")] });
    const now = news({ rating: "High (8.1)", trail: [dot("CVE record", "Used in attacks"), dot("Fixed now", "2.0")] });
    expect(after([before], [now])["f:1"]?.changes).toEqual(["Fixed now: now “2.0”.", "Severity: now “High (8.1)”."]);
    expect(after([now], [before])["f:1"]?.state).toBe("known");
  });

  it("reports a changed shared value after regrouping without repeatedly reporting it on a split", () => {
    const one = news({ trail: [dot("Fixed now", "2.0")] });
    const two = news({ ...one, id: "f:2", record: "CVE-2030-2", records: ["CVE-2030-2"] });
    const grouped = news({ ...one, id: "f:9", records: ["CVE-2030-1", "CVE-2030-2"], trail: [dot("Fixed now", "2.1")] });
    const initial = compareNews([one, two], [], [], at);
    const changed = compareNews([grouped], initial.known, [], at);
    expect(changed.marks["f:9"]?.changes).toEqual(["Fixed now: was “2.0”, is now “2.1”."]);
    const split = compareNews([one, two].map((n) => ({ ...n, trail: grouped.trail })), changed.known, [], at);
    expect(Object.values(split.marks).map((mark) => mark.state)).toEqual(["known", "known"]);
  });

  it("does not invent a single former value when regrouped cards disagree", () => {
    const one = news({ trail: [dot("Fixed now", "2.0")] });
    const two = news({ ...one, id: "f:2", record: "CVE-2030-2", records: ["CVE-2030-2"], trail: [dot("Fixed now", "2.1")] });
    const grouped = news({ ...one, id: "f:9", records: ["CVE-2030-1", "CVE-2030-2"], trail: [dot("Fixed now", "2.1")] });
    expect(after([one, two], [grouped])["f:9"]?.changes).toEqual([]);
  });

  it("keeps the previous facts for a record dropped from a card with the same ID", () => {
    const group = news({ records: ["CVE-2030-1", "CVE-2030-2"], trail: [dot("Fixed now", "2.0")] });
    const first = compareNews([group], [], [], at);
    const reduced = compareNews([news({ trail: [dot("Fixed now", "2.1")] })], first.known, [], at);
    const two = news({ id: "f:2", record: "CVE-2030-2", records: ["CVE-2030-2"], trail: [dot("Fixed now", "2.0")] });
    expect(compareNews([two], reduced.known, [], at).marks["f:2"]?.state).toBe("known");
  });

  it("holds a finished result against the memory once, and an unfinished one never", () => {
    expect(settleNews(run("cut", [news()], false))).toBeNull();
    expect(remembered().known).toEqual([]);
    expect(settleNews(run("a", [news()]))).toMatchObject({ first: true });
    expect(remembered().marks).toEqual({ run: "a", of: {} });
    expect(settleNews(run("b", [news()]))).toEqual({ fresh: [], first: false });
    expect(settleNews(run("b", [news()]))).toBeNull();
    expect(settleNews(run("c", [news({ rating: "Critical (9.8)" })]))?.fresh).toHaveLength(1);
  });

  it("knows an ID that was seen before the facts were kept", () => {
    remember({ seen: ["f:1"] });
    expect(settleNews(run("a", [news()]))).toEqual({ fresh: [], first: false });
  });
});

const status = (id: string, final: boolean): RunStatus => ({ id, state: final ? "finished" : "cancelled", phase: "checking", phase_label: "Verifying", cancel_requested: false, started_at: at, updated_at: at, created_at: at, scope: finding.scope, progress: { requests: 0, round: 0, records: 0, comparisons: 0 }, partial_available: true, final_available: final, outcome: null });

describe("the result that counts", () => {
  it("does not let a check that was cut short replace a finished one", () => {
    const both = [status("new", false), status("old", true)].map((r) => ({ ...r, scope: { ...r.scope, mode: "nuggets" as const, identifiers: [] } }));
    expect(lastNews(both)?.id).toBe("old");
    expect(lastNews(both.slice(0, 1))?.id).toBe("new");
  });

  it("can be searched for its news and its stories, and exported with every other check", async () => {
    const kinds = new Set(passagesOf(finding, "r").map((p) => p.kind));
    expect(kinds.has("News")).toBe(true);
    expect(passagesOf({ ...finding, stories: [{ id: "s:1", record: "CVE-2030-1", kind: "versions", title: "The end moved", means: "m", steps: [], places: [], checked: [], open: [] }] }, "r").some((p) => p.kind === "What happened")).toBe(true);
    const file = await newsExport([finding]);
    expect(file.runs[0]).toMatchObject({ run_id: finding.run_id, news: (finding.fixes ?? []).map((n) => n.id) });
    expect((await newsExport([finding, finding])).sha256_log).not.toBe(file.sha256_log);
  });
});
