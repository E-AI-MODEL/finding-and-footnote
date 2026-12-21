import { describe, expect, it } from "vitest";

import { deepSearchInput, deeperGain } from "@/lib/deep-search";
import { exploredQueries } from "@/lib/engine/chain";
import { findingToMarkdown } from "@/lib/sil.report";
import type { Comparison, Evidence, Finding } from "@/lib/sil.schema";

const finding: Finding = {
  schema: "sil-explorer/finding/v1",
  run_id: "run-1",
  final: true,
  origin: "live_research",
  outcome: "completed",
  evidence_status: "change_observed",
  observed_at: "2026-12-21T11:00:00Z",
  scope: {
    mode: "identifier",
    identifiers: ["CVE-2030-12345"],
    focus: ["remediation due date"],
    keywords: [],
    examined_records: ["CVE-2030-12345", "GHSA-jfh8-c2jp-5v3q"],
    window_days: 30,
    fields: ["deadline"],
    publishers: [],
    directed: false,
    records: ["CVE-2030-12345", "GHSA-jfh8-c2jp-5v3q"],
    matched: 0,
  },
  answer: "The due date was changed.",
  conclusion: null,
  coverage: [],
  comparisons: [],
  records: [],
  links: [],
  sources: [],
  not_established: ["Why the due date was changed."],
  open_questions: [{ text: "Severity was not found.", record: "CVE-2030-12345", subject: "severity" }],
  evidence: [],
  counts: { requests: 4, observations: 2, comparisons: 0, different: 0, equal: 0, rounds: 1 },
};

describe("results-first output", () => {
  it("holds back nothing in the report: the answer, what was not established and the open questions", () => {
    const report = findingToMarkdown(finding);
    expect(report).toContain("The due date was changed.");
    expect(report).toContain("### Not established");
    expect(report).toContain("Why the due date was changed.");
    expect(report).toContain("### Open questions");
    expect(report).toContain("Severity was not found.");
    for (const section of ["## 1. Executive summary", "## 2. Comparison", "## 3. Sources checked", "## 4. Evidence"]) expect(report).toContain(section);
  });

  it("turns open questions and related records into bounded deeper-search candidates", () => {
    const input = deepSearchInput(finding);
    expect(input?.candidates[0]?.query).toBe("CVE-2030-12345 severity");
    expect(input?.candidates.map((candidate) => candidate.query)).toContain("GHSA-jfh8-c2jp-5v3q");
    expect(input?.candidates.length).toBeLessThanOrEqual(10);
    expect(input).not.toHaveProperty("question");
  });

  it("keeps a deeper search on the queried advisory and its aliases", () => {
    const linked = { ...finding, scope: { ...finding.scope, examined_records: [...finding.scope.examined_records, "CVE-2031-77777"] } };
    const queries = deepSearchInput(linked)?.candidates.map((candidate) => candidate.query) ?? [];
    expect(queries).toContain("GHSA-jfh8-c2jp-5v3q");          // an alias of the queried record
    expect(queries).not.toContain("CVE-2031-77777");            // a record it merely links to
    expect(queries.every((query) => query.includes("CVE-2030-12345") || query === "GHSA-jfh8-c2jp-5v3q")).toBe(true);
  });
});

const panel = (publisher: string, value: string) => ({
  role: "a",
  publisher,
  channel: "api",
  record: "CVE-2030-12345",
  value,
  value_present: true,
  published_at: null,
  effective_at: null,
  observed_at: null,
  url: "https://example.org/record",
  evidence_ref: null,
});

const comparison = (field: string, result: Comparison["result"], values: [string, string]): Comparison => ({
  id: `c-${field}`,
  kind: "side_by_side",
  result,
  field,
  field_label: field,
  record: "CVE-2030-12345",
  relevant: true,
  relation: { type: "compared", directed: false, label: "Compared", documentation: null, edge: null },
  panels: [panel("NVD", values[0]), panel("GitHub", values[1])],
  timing: null,
  freshness: null,
  notes: [],
  analysis: null,
  statement: "",
});

const proof = (locator: string): Evidence => ({
  ref: "e1",
  observation: "o1",
  publisher: "NVD",
  record: "CVE-2030-12345",
  field: "severity",
  field_label: "Severity",
  recorded_value: "9.8",
  version_at: null,
  source_url: "https://example.org/record",
  locator,
  sha256: null,
  retrieved_at: null,
  commit: null,
  fragment: null,
});

const scope = (focus: string[]) => ({ mode: "identifier", identifiers: ["CVE-2030-12345"], focus, keywords: [], fields: [], publishers: [], directed: false, window_days: null });

describe("deeper search", () => {
  it("never offers a search that was already done from the same first result", () => {
    const input = deepSearchInput(finding, ["CVE-2030-12345 severity"]);
    expect(input?.candidates.map((candidate) => candidate.query)).not.toContain("CVE-2030-12345 severity");
    const all = deepSearchInput(finding)?.candidates.map((candidate) => candidate.query) ?? [];
    expect(all.length).toBeGreaterThan(0);
    expect(deepSearchInput(finding, all)).toBeNull();
  });

  it("collects the searches of the whole chain, but not ones that were stopped", () => {
    const records: Parameters<typeof exploredQueries>[0] = [
      { id: "root", status: { state: "finished", scope: scope(["remediation due date"]) } },
      { id: "child", parent_id: "root", lead: "CVE-2030-12345 severity", status: { state: "finished", scope: scope(["severity"]) } },
      { id: "grandchild", parent_id: "child", lead: "GHSA-jfh8-c2jp-5v3q", status: { state: "running", scope: { ...scope([]), identifiers: ["GHSA-jfh8-c2jp-5v3q"] } } },
      { id: "stopped", parent_id: "root", lead: "CVE-2030-12345 affected versions", status: { state: "cancelled", scope: scope(["affected versions"]) } },
      { id: "partial", parent_id: "root", lead: "CVE-2030-12345 affected versions", status: { state: "finished", outcome: "partial", scope: scope(["affected versions"]) } },
      { id: "elsewhere", status: { state: "finished", scope: { ...scope([]), identifiers: ["CVE-2031-0001"] } } },
    ];
    const fromRoot = exploredQueries(records, "root");
    expect(fromRoot.toSorted()).toEqual(["CVE-2030-12345 due date", "CVE-2030-12345 severity", "GHSA-jfh8-c2jp-5v3q"]);
    expect(exploredQueries(records, "grandchild").toSorted()).toEqual(fromRoot.toSorted());
  });

  it("counts only what the deeper result holds that the earlier one did not", () => {
    const before: Finding = { ...finding, comparisons: [comparison("deadline", "changed", ["2030-01-01", "2030-02-01"])], evidence: [proof("a")] };
    const after: Finding = {
      ...finding,
      scope: { ...finding.scope, examined_records: [...finding.scope.examined_records, "CVE-2030-99999"] },
      comparisons: [
        comparison("deadline", "changed", ["2030-01-01", "2030-02-01"]),
        comparison("severity", "different", ["9.8", "7.5"]),
        comparison("status", "equal", ["Known", "Known"]),
      ],
      evidence: [proof("a"), proof("b"), proof("c")],
    };
    expect(deeperGain(before, after)).toEqual({ differences: 1, comparisons: 2, records: ["CVE-2030-99999"], evidence: 2 });
    expect(deeperGain(before, { ...after, comparisons: [...after.comparisons, ...after.comparisons], evidence: [...after.evidence, ...after.evidence] })).toEqual(deeperGain(before, after));
    expect(deeperGain(after, after)).toEqual({ differences: 0, comparisons: 0, records: [], evidence: 0 });
  });
});
