// What the browser checks of a result: the conclusions belong to the evidence, an older file still opens, and what was read is told.
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";

import { AuditDetails } from "@/components/sil/AuditDetails";
import { PublicationsView } from "@/components/sil/PublicationsView";
import { emptyInquiryLog, mergeInquiry } from "@/lib/sil.inquiry";
import { publicationsText } from "@/lib/sil.publications";
import { findingToExport, findingToMarkdown, historyExport, readReportBundle, verifyAuditDigest } from "@/lib/sil.report";
import { findingSchema, type Finding } from "@/lib/sil.schema";
import rawOld from "./fixtures/gold.json";
import rawOutcome from "./fixtures/outcome.json";
import rawPublications from "./fixtures/publications.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a> }));

const outcome = findingSchema.parse(rawOutcome), published = findingSchema.parse(rawPublications), old = findingSchema.parse(rawOld);
const changed = (from: Finding, change: (f: Finding) => void): Finding => { const f = structuredClone(from); change(f); return f; };

describe("the checksum of the conclusions", () => {
  it("is the same in Python and in the browser", async () => {
    expect(outcome.integrity?.sha256_outcome).toMatch(/^[0-9a-f]{64}$/);
    expect(await verifyAuditDigest(outcome)).toBe(true);
    expect(await verifyAuditDigest(published)).toBe(true);
  });
  it.each([
    ["the answer", (f: Finding) => { f.answer = "Everything is fine."; }],
    ["a golden nugget", (f: Finding) => { const n = f.gold?.[0]; if (n) n.title = "Proven loss"; }],
    ["a station of a chain", (f: Finding) => { const s = f.chains?.[0]?.stations[0]; if (s) s.value = "Something else"; }],
    ["the engine version", (f: Finding) => { if (f.integrity) f.integrity.engine_commit = "0".repeat(40); }],
    ["the checksum itself, left out", (f: Finding) => { delete f.integrity?.sha256_outcome; }],
  ])("no longer fits after a change of %s", async (_, change) => {
    expect(await verifyAuditDigest(changed(outcome, change))).toBe(false);
  });
  it("is not asked of an older file, which opens and says that it was not recorded", async () => {
    expect(old.integrity?.sha256_outcome).toBeUndefined();
    expect(await verifyAuditDigest(old)).toBe(true);
    expect(readReportBundle(JSON.stringify(findingToExport(old)))).not.toBeNull();
    render(<AuditDetails finding={old} imported />);
    expect(screen.getByText(/no checksum of the conclusions was recorded/)).toBeTruthy();
  });
});

describe("what was new in the CVE list", () => {
  it("tells how much was listed, read and looked at", () => {
    render(<PublicationsView finding={published} />);
    expect(screen.getByText("4 of 4 read")).toBeTruthy();
    expect(screen.getByText("maker: 3 CVEs in one publication")).toBeTruthy();
    expect(findingToMarkdown(published)).toContain("Looked at further: CVE-2030-90002");
  });
  it("names what was not read, without a claim about its weight", () => {
    const p = published.publications;
    if (!p) throw new Error("Missing publications");
    expect(publicationsText({ ...p, listed_records: 325, read_records: 232, publications: 80 })).toBe(
      "325 new CVE records were listed. 232 were read, from 80 publications. 93 records were not read: this run had no room for more. That says nothing about their weight.");
  });
  it("travels with the export and cannot differ from it", () => {
    const file = JSON.parse(JSON.stringify(findingToExport(published)));
    expect(readReportBundle(JSON.stringify(file))).not.toBeNull();
    file.publications.read_records = 1;
    expect(readReportBundle(JSON.stringify(file))).toBeNull();
  });
});

describe("the export of all runs", () => {
  it("says that it holds every run and binds the whole", async () => {
    const board = mergeInquiry(emptyInquiryLog, published);
    const file = await historyExport(board);
    expect(file.holds).toContain("all runs");
    expect(file.runs).toHaveLength(1);
    expect(file.question_count).toBe(board.entries.length);
    expect(file.findings).toEqual(board.findings);
    const first = board.entries[0];
    if (!first) throw new Error("Missing entry");
    const noted = { ...board, entries: [{ ...first, history: [...first.history, { status: "deferred" as const, at: "2030-01-27T00:00:00Z", note: "Later", evidence_run: null }] }, ...board.entries.slice(1)] };
    expect((await historyExport(noted)).sha256_log).not.toBe(file.sha256_log);
  });
});
