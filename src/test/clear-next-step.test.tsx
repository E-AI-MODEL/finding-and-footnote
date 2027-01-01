import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { exportChoices } from "@/components/sil/ExportMenu";
import { RunProgress } from "@/components/sil/RunProgress";
import { ActionMenu } from "@/components/sil/ActionMenu";
import { outcomeRows } from "@/lib/sil.outcome";
import { plainQuestion, topQuestions } from "@/lib/sil.plain";
import { findingToMarkdown } from "@/lib/sil.report";
import { findingSchema, statusSchema } from "@/lib/sil.schema";
import inquiryRaw from "./fixtures/inquiry.json";
import silentRaw from "./fixtures/silent.json";

const inquiry = findingSchema.parse(inquiryRaw);
const silent = findingSchema.parse(silentRaw);

describe("questions in everyday words", () => {
  // The left side is what the engine wrote in the live runs of 24 December 2026.
  it.each([
    ["What explains the recorded change in GHSA-jrcm-x6cp-c752 / references between 2026-12-24T15:31:40+00:00 and 2026-12-24T18:31:41+00:00?", null, "The links in GHSA-jrcm-x6cp-c752 changed on 24 December 2026. Where did that come from?"],
    ["What explains the recorded change in CVE-2026-159143 / commit_mention:M-nj/cvelistv5-cveServicesAdapterTest between 2026-12-24T02:49:41+00:00 and 2026-12-24T16:54:15+00:00?", null, "M-nj/cvelistv5-cveServicesAdapterTest mentioned CVE-2026-159143 again on 24 December 2026. What changed there?"],
    ["What explains the recorded change in CVE-2030-12345 / due_date between 2030-01-24T08:00:00+00:00 and 2030-01-25T08:00:00+00:00?", null, "The remediation due date of CVE-2030-12345 changed on 25 January 2030. Why?"],
    ["When do NVD, GitHub Advisory Database, OSV.dev carry the newly published CVE-2026-159285, and do they then show the same severity, versions and instructions?", "CVE-2026-159285", "CVE-2026-159285 is new. When do NVD, GitHub Advisory Database, OSV.dev show it, and do they say the same?"],
    ["Do downstream records reflect the newly listed KEV entry and its applicable instructions?", "CVE-2026-145459", "CISA now lists CVE-2026-145459 as exploited. Did other sources pass on the deadline and the instructions?"],
    ["Is there evidence for or against this recorded statement: “[relation] lucas-albers-lz4/codeql-ucode-ledger issue #29 (created 2026-12-24T20:42:15+00:00) names GHSA-788h-w5m4-j5xv. Whether lucas-albers-lz4/codeql-ucode-ledger consumes data about GHSA-788h-w5m4-j5xv from a specific publisher is not established.”?", null, "lucas-albers-lz4/codeql-ucode-ledger mentions GHSA-788h-w5m4-j5xv. Where does it get its information?"],
    ["Is there evidence for or against this recorded statement: “[explanation] CVE-2026-159459 gained https://sqlite.org/bugs/forumpost/537c591928 in its CVE record at 2026-12-24T15:47:49.789000+00:00 (container: VulnCheck, commit f556); GHSA-jrcm-x6cp-c752 shows the same reference(s) from 2026-12-24T18:31:41+00:00. That the advisory took them from the CVE record is not established.”?", null, "CVE-2026-159459 had a new link before GHSA-jrcm-x6cp-c752 did. Did the advisory take it from there?"],
  ])("%s", (exact, subject, plain) => expect(plainQuestion(exact, subject)).toBe(plain));

  it("leaves a question that no rule knows as the engine wrote it", () => {
    for (const text of ["Why did CVE-2030-1 leave the CISA KEV catalog, and do other sources still show it as listed?", "Is there evidence for or against this recorded statement: “[other] something new”?"]) expect(plainQuestion(text)).toBe(text);
  });

  it("keeps the exact question in the export", () => {
    const [q] = inquiry.inquiry?.inquiries ?? [];
    expect(findingToMarkdown(inquiry)).toContain(q?.open_question ?? "?");
  });

  it("puts at most three on top, in the engine's order, one of each kind and none that was settled", () => {
    const all = inquiry.inquiry?.inquiries ?? [];
    const top = topQuestions(all, new Set());
    expect(top.length).toBeLessThanOrEqual(3);
    expect(top.map((q) => all.indexOf(q))).toEqual(top.map((q) => all.indexOf(q)).toSorted((a, b) => a - b));
    expect(top.some((q) => q.origin.startsWith("nugget_") || q.origin.startsWith("agent_"))).toBe(false);
    const [first] = top;
    if (!first) throw new Error("fixture without a question");
    expect(topQuestions(all, new Set([first.id]))).not.toContain(first);
    expect(topQuestions([first, { ...first, id: "f".repeat(64), subject: "CVE-2030-2" }], new Set())).toEqual([first]);
  });
});

describe("the outcome in four lines", () => {
  it("names what is silently missing, and says so when nothing was found", () => {
    const rows = outcomeRows(silent);
    expect(rows.map((r) => r.label)).toEqual(["Missing", "Changed", "Different", "Not checked"]);
    expect(rows[0]).toMatchObject({ found: true, text: "A product list leaves something out: CVE-2022-26771." });
    expect(outcomeRows(inquiry)[0]).toMatchObject({ found: false });
  });
  it("never hides a source that did not answer", () => {
    const partly = { ...silent, coverage: silent.coverage.map((c, i) => (i === 0 ? { ...c, state: "not_examined" as const } : c)) };
    expect(outcomeRows(partly)[3]?.text).toContain(silent.coverage[0]?.publisher);
  });
});

describe("what a page shows while it works and when it is done", () => {
  const run = statusSchema.parse({
    id: "a".repeat(32), state: "running", phase: "fetching", phase_label: "Fetching records", cancel_requested: false, started_at: "2030-01-01T00:00:00Z", updated_at: "2030-01-01T00:00:00Z", created_at: "2030-01-01T00:00:00Z",
    scope: { mode: "identifier", identifiers: ["CVE-2030-12345"], focus: [], keywords: [], fields: [], publishers: [], directed: false, window_days: null },
    progress: { requests: 1, round: 1, records: 1, comparisons: 1 }, live: { now: "Reading NVD", found: ["One"], found_total: 1, seconds_limit: 270 }, partial_available: false, final_available: false, outcome: null,
  });
  it("starts with the status and folds the rest", () => {
    const { container } = render(<RunProgress run={run} stopping={false} onStop={() => undefined} />);
    expect(screen.getByRole("status")).toHaveTextContent("Reading NVD");
    expect([...container.querySelectorAll("details")].map((d) => d.open)).toEqual([false, false]);
    expect(container.querySelector("h1")?.compareDocumentPosition(container.querySelector("details") ?? container)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  });
  it("says of every export what it is good for", () => {
    const go = vi.fn();
    const choices = exportChoices(silent, silent.run_id);
    render(<ActionMenu label="Share" name="this result" acts={choices.map((c) => ({ ...c, run: go }))} />);
    fireEvent.keyDown(screen.getByRole("button", { name: /^Share ?: this result$/ }), { key: "Enter" });
    for (const c of choices) expect(screen.getByText(c.hint)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Continue with your AI assistant"));
    expect(go).toHaveBeenCalledTimes(1);
  });
});
