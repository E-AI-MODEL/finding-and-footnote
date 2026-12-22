import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { brief, exploitedRecords } from "@/lib/sil.brief";
import { deferredTasks, sameKind } from "@/lib/sil.groups";
import { findingToMarkdown } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";

const finding = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/inquiry.json", "utf8")));

describe("grouping without leaving anything out", () => {
  it("takes the same task together and says how often it came up", () => {
    const task = { subject: "Compare CVE-2030-1", reason: "budget_deferred" };
    expect(deferredTasks([task, { ...task, subject: "Other" }, task])).toEqual(["Compare CVE-2030-1: no room left in this run (planned 2 times)", "Other: no room left in this run"]);
  });
  it("keeps every question in the export when the same kind stands together", () => {
    const first = finding.inquiry?.inquiries[0];
    if (!finding.inquiry || !first) throw new Error("Missing fixture inquiry");
    const copies = ["CVE-2030-1", "CVE-2030-2", "CVE-2030-3"].map((subject) => ({ ...first, id: subject, subject, open_question: `What about ${subject}?` }));
    const changed = { ...finding, inquiry: { ...finding.inquiry, inquiries: copies } };
    expect(sameKind(copies, (q) => q)).toHaveLength(1);
    const text = findingToMarkdown(changed);
    expect(text).toContain("3 questions of the same kind:");
    for (const q of copies) expect(text).toContain(q.open_question);
  });
});

describe("scores of different CVSS versions", () => {
  it("are not called different in the headline", () => {
    const check = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/full-check.json", "utf8")));
    const first = check.comparisons.find((c) => c.kind === "lineage" && c.panels.length === 2);
    if (!first || !check.conclusion) throw new Error("Missing comparison");
    const c = { ...first, kind: "plain" as const, result: "not_directly_comparable" as const, relevant: true };
    const text = brief({ ...check, comparisons: [c], conclusion: { ...check.conclusion, trails: [c.id], sentence: "Two values CVSS:3.0/x and CVSS:3.1/y." } }).headline;
    expect(text).toContain("cannot be compared");
    expect(text).not.toContain("a different");
  });
  it("leave a long sentence about affected versions as it is", () => {
    const check = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/full-check.json", "utf8")));
    const first = check.comparisons[0];
    if (!first || !check.conclusion) throw new Error("Missing comparison");
    const c = { ...first, kind: "side_by_side" as const, field: "affected_versions", result: "not_directly_comparable" as const, relevant: true };
    const sentence = `Two sources describe the affected versions, each in its own format; ${"all of them name these versions: 1.2.3. ".repeat(3)}`.trim();
    expect(brief({ ...check, comparisons: [c], conclusion: { ...check.conclusion, trails: [c.id], sentence } }).headline).toBe(sentence);
  });
});

describe("exploited vulnerabilities", () => {
  it("lead an open search, with their due date", () => {
    expect(exploitedRecords(finding).flatMap((e) => e.records)).toContain("CVE-2030-12345");
    expect(brief(finding).headline).toMatch(/^CISA lists CVE-2030-12345 as exploited/);
  });
  it("take the date from CISA itself, whatever a copy says and whatever the order", () => {
    const line = finding.comparisons.find((c) => c.field === "due_date" && c.kind === "lineage" && c.panels.some((p) => p.channel.startsWith("kev-")) && c.panels.some((p) => !p.channel.startsWith("kev-")));
    if (!line) throw new Error("Missing due date comparison");
    const stale = { ...line, panels: line.panels.map((p) => (p.channel.startsWith("kev-") ? { ...p, value: "2030-03-03" } : { ...p, value: "2029-01-01" })) };
    const others = finding.comparisons.filter((c) => c.field !== "due_date");
    for (const comparisons of [[...others, stale], [stale, ...others]]) expect(exploitedRecords({ ...finding, comparisons })[0]).toMatchObject({ due: "2030-03-03", passed: false });
  });
  it("do not take over the headline when a record was asked for", () => {
    expect(brief({ ...finding, scope: { ...finding.scope, identifiers: ["CVE-2030-12345"] } }).headline).not.toMatch(/^CISA lists/);
  });
  it("say that a due date has passed only when it has", () => {
    const due = exploitedRecords(finding)[0]?.due ?? "";
    expect(exploitedRecords({ ...finding, observed_at: "2029-01-01T00:00:00Z" })[0]?.passed).toBe(false);
    expect(due && exploitedRecords({ ...finding, observed_at: "2031-01-01T00:00:00Z" })[0]?.passed).toBe(true);
  });
});
