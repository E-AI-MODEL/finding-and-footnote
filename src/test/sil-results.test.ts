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
    focus: ["de deadline"],
    keywords: [],
    examined_records: ["CVE-2030-12345", "GHSA-jfh8-c2jp-5v3q"],
    window_days: 30,
    fields: ["deadline"],
    publishers: [],
    directed: false,
    records: ["CVE-2030-12345"],
  },
  answer: "De deadline is aangepast.",
  conclusion: null,
  coverage: [],
  comparisons: [],
  records: [],
  links: [],
  sources: [],
  not_established: ["Waarom de deadline is aangepast."],
  open_questions: [{ text: "De ernst is niet gevonden.", record: "CVE-2030-12345", subject: "severity" }],
  evidence: [],
  counts: { requests: 4, observations: 2, comparisons: 0, different: 0, equal: 0, rounds: 1 },
};

describe("results-first output", () => {
  it("keeps open-question lists out of the report, but says what was not established", () => {
    const report = findingToMarkdown(finding, {});
    expect(report).toContain("De deadline is aangepast.");
    expect(report).not.toContain("Vragen die nog openstaan");
    expect(report).toContain("## Niet vastgesteld");
    expect(report).toContain("Waarom de deadline is aangepast.");
  });

  it("turns open questions and related records into bounded deeper-search candidates", () => {
    const input = deepSearchInput(finding);
    expect(input?.candidates[0]?.query).toBe("CVE-2030-12345 ernst");
    expect(input?.candidates.map((candidate) => candidate.query)).toContain("GHSA-jfh8-c2jp-5v3q");
    expect(input?.candidates.length).toBeLessThanOrEqual(10);
    expect(input).not.toHaveProperty("question");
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
  relation: { type: "compared", directed: false, label: "Vergeleken", documentation: null, edge: null },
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
  field_label: "Ernst",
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
    const input = deepSearchInput(finding, ["CVE-2030-12345 ernst"]);
    expect(input?.candidates.map((candidate) => candidate.query)).not.toContain("CVE-2030-12345 ernst");
    const all = deepSearchInput(finding)?.candidates.map((candidate) => candidate.query) ?? [];
    expect(all.length).toBeGreaterThan(0);
    expect(deepSearchInput(finding, all)).toBeNull();
  });

  it("collects the searches of the whole chain, but not ones that were stopped", () => {
    const records: Parameters<typeof exploredQueries>[0] = [
      { id: "root", status: { state: "finished", scope: scope(["de deadline"]) } },
      { id: "child", parent_id: "root", lead: "CVE-2030-12345 ernst", status: { state: "finished", scope: scope(["de ernst"]) } },
      { id: "grandchild", parent_id: "child", lead: "GHSA-jfh8-c2jp-5v3q", status: { state: "running", scope: { ...scope([]), identifiers: ["GHSA-jfh8-c2jp-5v3q"] } } },
      { id: "stopped", parent_id: "root", lead: "CVE-2030-12345 versies", status: { state: "cancelled", scope: scope(["kwetsbare versies"]) } },
      { id: "elsewhere", status: { state: "finished", scope: { ...scope([]), identifiers: ["CVE-2031-0001"] } } },
    ];
    const fromRoot = exploredQueries(records, "root");
    expect(fromRoot.toSorted()).toEqual(["CVE-2030-12345 deadline", "CVE-2030-12345 ernst", "GHSA-jfh8-c2jp-5v3q"]);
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
    expect(deeperGain(after, after)).toEqual({ differences: 0, comparisons: 0, records: [], evidence: 0 });
  });
});
