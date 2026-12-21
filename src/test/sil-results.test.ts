import { describe, expect, it } from "vitest";

import { deepSearchInput } from "@/lib/deep-search";
import { findingToMarkdown } from "@/lib/sil.format";
import type { Finding } from "@/lib/sil.schema";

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
  },
  answer: "De deadline is aangepast.",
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
  it("keeps uncertainty sections out of the downloaded report", () => {
    const report = findingToMarkdown(finding, {});
    expect(report).toContain("De deadline is aangepast.");
    expect(report).not.toContain("Wat we niet weten");
    expect(report).not.toContain("Vragen die nog openstaan");
    expect(report).not.toContain("Waarom de deadline is aangepast.");
  });

  it("turns open questions and related records into bounded deeper-search candidates", () => {
    const input = deepSearchInput(finding);
    expect(input?.candidates[0]?.query).toBe("CVE-2030-12345 ernst");
    expect(input?.candidates.map((candidate) => candidate.query)).toContain("GHSA-jfh8-c2jp-5v3q");
    expect(input?.candidates.length).toBeLessThanOrEqual(10);
    expect(input).not.toHaveProperty("question");
  });
});
