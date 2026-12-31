// The questions of the last run stand apart from older ones, and the age of a change follows its own date.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { changeAge } from "@/lib/sil.format";
import { emptyInquiryLog, mergeInquiry } from "@/lib/sil.inquiry";
import { inquiryOverview, splitByRun } from "@/lib/sil.overview";
import { findingToExport, readReportBundle } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";

const first = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/inquiry.json", "utf8")));

describe("the last run and earlier runs", () => {
  it("keeps every question and counts a repeated one as current", () => {
    const asked = first.inquiry?.inquiries ?? [];
    const again = asked[0];
    if (!first.inquiry || !again) throw new Error("Missing fixture inquiry");
    const later = { ...first, run_id: "later", observed_at: "2031-01-01T00:00:00+00:00", inquiry: { ...first.inquiry, inquiries: [again, { ...again, id: "new" }] } };
    const board = mergeInquiry(mergeInquiry(emptyInquiryLog, first), later);
    const { latest, earlier } = splitByRun(board.entries, board);
    expect(latest.map((e) => e.item.id).toSorted()).toEqual([again.id, "new"].toSorted());
    expect(earlier).toHaveLength(asked.length - 1);
    const told = inquiryOverview(board);
    expect([told.latest_run, told.from_latest_run.questions, told.from_earlier_runs.questions]).toEqual(["later", 2, asked.length - 1]);
    expect(told.from_latest_run.by_kind).toEqual({ [again.origin]: 2 });
  });
});

describe("the age of a change", () => {
  it("corrects a recorded label that contradicts the dates", () => {
    const panel = first.comparisons[0]?.panels[0];
    if (!panel) throw new Error("Missing panel");
    const at = (effective_at: string) => changeAge({ kind: "revision", freshness: "Changed more than 30 days ago", panels: [{ ...panel, effective_at, observed_at: "2026-12-31T21:10:45+00:00" }] });
    expect(at("2026-12-28T14:11:41+00:00")).toBe("Changed in the last 7 days");
    expect(at("2026-10-06T10:31:31+00:00")).toBe("Changed more than 30 days ago");
  });
  it("still opens a file that was exported with the recorded label", () => {
    const change = first.comparisons.find((c) => c.kind === "revision");
    if (!change) throw new Error("Missing revision");
    const [before, after] = change.panels;
    if (!before || !after) throw new Error("Missing panel");
    const freshness = "Changed more than 30 days ago";
    const old = { ...first, comparisons: first.comparisons.map((c) => (c === change ? { ...c, freshness, panels: [before, { ...after, effective_at: "2030-01-25T00:00:00+00:00", observed_at: "2030-01-26T12:00:00+00:00" }] } : c)) };
    const file = findingToExport(old);
    const notes = file.claims.find((c) => c.id === change.id)?.notes ?? [];
    expect(notes).toContain("Changed in the last 7 days");
    const words = (label: string) => JSON.stringify({ ...file, claims: file.claims.map((c) => (c.id === change.id ? { ...c, notes: c.notes.map((n) => (n === "Changed in the last 7 days" ? label : n)) } : c)) });
    expect(readReportBundle(words(freshness))).not.toBeNull();
    expect(readReportBundle(words("Changed yesterday"))).toBeNull();
  });
});
