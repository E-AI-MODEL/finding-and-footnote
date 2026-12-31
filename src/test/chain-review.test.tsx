import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ChainView } from "@/components/sil/ChainView";
import { deepSearchInput, deepSearchInputSchema } from "@/lib/deep-search";
import { forRecord } from "@/lib/engine/carry";
import { planGithubRequest } from "@/lib/github-proxy";
import { relatedLines, revisionLines } from "@/lib/sil.gold";
import { findingToExport, findingToMarkdown, readReport, verifyAuditDigest } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import raw from "./fixtures/timeline.json";
import legacy from "./fixtures/receivers.json";

const finding = findingSchema.parse(raw);
const row = finding.chains?.find((c) => c.subject === "deadline");
if (!row) throw new Error("Missing timeline");

describe("Python findings in the browser", () => {
  it("keeps both transitions in source order through display and export", async () => {
    const lines = revisionLines(finding, row);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain("2030-01-16 → 2030-01-22");
    expect(lines[1]).toContain("2030-01-22 → 2030-02-01");
    render(<ChainView finding={finding} chain={row} />);
    expect(screen.getByText("Source history (2 changes)")).toBeTruthy();
    for (const line of lines) {
      expect(screen.getByText(line)).toBeTruthy();
      expect(findingToMarkdown(finding)).toContain(line);
    }
    const restored = readReport(JSON.stringify(findingToExport(finding)));
    expect(restored?.chains).toEqual(finding.chains);
    expect(restored && await verifyAuditDigest(restored)).toBe(true);
    const old = findingSchema.parse(legacy);
    expect(findingToExport(old).engine?.commit).toBe(old.integrity?.engine_commit);
    expect(findingToMarkdown(old)).toContain(old.integrity?.engine_commit);
  });

  it("accepts reordered object keys but rejects changes to values, fields or array order", () => {
    const file = findingToExport(finding);
    const reordered = Object.fromEntries(Object.entries(file.integrity ?? {}).toReversed());
    const report = { ...file, integrity: reordered };
    expect(readReport(JSON.stringify(report))).toEqual(finding);
    expect(readReport(JSON.stringify({ ...report, integrity: { ...reordered, validated: -1 } }))).toBeNull();
    expect(readReport(JSON.stringify({ ...report, integrity: { ...reordered, extra: true } }))).toBeNull();
    expect(readReport(JSON.stringify({ ...report, claims: file.claims.toReversed() }))).toBeNull();
  });

  it("rejects duplicated, reversed and missing references", () => {
    for (const ids of [[], row.comparison_ids.toReversed(), [...row.comparison_ids, ...row.comparison_ids], ["c:bad"]]) {
      expect(findingSchema.safeParse({ ...finding, chains: [{ ...row, comparison_ids: ids }] }).success).toBe(false);
    }
  });

  it("connects only other rows about the same record", () => {
    expect(relatedLines({ chains: [row, { ...row, id: "another", title: "Same" }, { ...row, id: "second", record: row.record + "0", title: "Different" }] }, row)).toEqual(["Same"]);
  });

  it("sends counts to the chooser without the prior question or captures", () => {
    const asked = { record: row.record, question: "private context", outcome: "not_reached" as const, step: "", url: null, found: null };
    const input = deepSearchInput({ ...finding, carried: { from_run: "r", total: 2, readable: true, asked: [asked, { ...asked, record: row.record + "0" }], waiting: 0, no_step: 0, expired: 0 } }, ["earlier", "earlier"]);
    const data = deepSearchInputSchema.parse(input);
    expect(data.remainingQueries).toBe(9);
    expect(data.candidates.some((c) => c.context?.not_reached === 1)).toBe(true);
    expect(JSON.stringify(data)).not.toContain("private context");
  });

  it("narrows the saved Discovery without changing it or the journal", () => {
    const records = [row.record, row.record + "0", row.record];
    const entries = records.map((cve, i) => ({ origin_gap: String(i), inquiry: { records: [cve], cve } }));
    const open = ["0", "1"].map((gap) => ({ gap, question: gap, also: [] }));
    const kept = { run_id: "a".repeat(32), observed_at: "", journal: new Uint8Array([5]), state: JSON.stringify({ open, carry: JSON.stringify({ entries }) }) };
    const own = forRecord(kept, row.record);
    expect(own?.journal).toBe(kept.journal);
    expect(own?.state).not.toContain(row.record + "0");
    expect(own?.state).not.toContain('origin_gap\\":\\"2');
    expect(kept.state).toContain(row.record + "0");
    expect(forRecord(kept, "CVE-2000-1000")).toBeNull();
    expect(forRecord({ ...kept, state: "bad" }, row.record)).toBeNull();
  });

  it("restricts the extra page to bounded public PR searches", () => {
    const url = "/search/issues?q=CVE-2030-12345+is%3Apr&per_page=100&page=2";
    expect(planGithubRequest(url)?.target).toContain("is%3Apublic");
    expect(planGithubRequest(url.replace("page=2", "page=3"))).toBeNull();
    expect(planGithubRequest(url.replace("is%3Apr", "issue"))).toBeNull();
  });
});
