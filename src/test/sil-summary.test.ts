import { describe, expect, it } from "vitest";

import type { Comparison, Panel } from "@/lib/sil.schema";
import { keyFacts, notable, tally, vulnerabilityName } from "@/lib/sil.summary";

function panel(role: string, publisher: string, value: string): Panel {
  return { role, publisher, channel: "x", record: "CVE-2021-44228", value, value_present: value !== "", published_at: null, effective_at: null, observed_at: null, url: `https://example.org/${role}`, evidence_ref: null };
}

function comparison(id: string, kind: Comparison["kind"], result: Comparison["result"], field: string, values: [string, string], relevant = true): Comparison {
  const roles = kind === "revision" ? ["earlier", "later"] : ["source", "later"];
  return {
    id, kind, result, field, field_label: field, record: "CVE-2021-44228", relevant,
    relation: { type: "compared", directed: false, label: "", documentation: null, edge: null },
    panels: [panel(roles[0] ?? "a", "CISA KEV (kopie op GitHub)", values[0]), panel(roles[1] ?? "b", "NVD", values[1])],
    timing: null, freshness: null, notes: [], analysis: null, statement: "",
  };
}

const comparisons = [
  comparison("c:1", "revision", "changed", "references_count", ["68", "75"]),
  comparison("c:2", "lineage", "different", "cvss_v3_vector", ["A/E:H", "A"]),
  comparison("c:3", "lineage", "equal", "due_date", ["2021-12-24", "2021-12-24"]),
  comparison("c:4", "lineage", "equal", "listed", ["true", "true"]),
  comparison("c:5", "lineage", "equal", "date_added", ["2021-12-10", "2021-12-10"]),
  comparison("c:6", "lineage", "equal", "severity", ["critical", "critical"]),
  comparison("c:7", "lineage", "equal", "withdrawn_at", ["null", "null"]),
  comparison("c:8", "lineage", "equal", "vulnerability_name", ["Apache Log4j2 RCE", "Apache Log4j2 RCE"]),
  comparison("c:9", "revision", "changed", "due_date", ["2021-12-20", "2021-12-24"]),
];

describe("result summary", () => {
  it("leads with the facts the sources record, in Dutch terms", () => {
    const facts = keyFacts({ comparisons });
    expect(facts.map((f) => [f.label, f.value])).toEqual([
      ["Ernst", "Kritiek"],
      ["Actief misbruikt", "Ja, op de CISA KEV-lijst sinds 10 december 2021"],
      ["Hersteltermijn", "24 december 2021"],
    ]);
    expect(facts[0]?.source).toBe("CISA KEV");
    expect(vulnerabilityName({ comparisons })).toBe("Apache Log4j2 RCE");
  });

  it("uses the newest value of a changed field, never the old one", () => {
    const facts = keyFacts({ comparisons: [comparison("c:9", "revision", "changed", "due_date", ["2021-12-20", "2021-12-24"])] });
    expect(facts.map((f) => f.value)).toEqual(["24 december 2021"]);
  });

  it("flags a fact the sources do not agree on", () => {
    const facts = keyFacts({ comparisons: [comparison("c:6", "lineage", "different", "severity", ["critical", "high"])] });
    expect(facts[0]?.differs).toBe(true);
  });

  it("puts changes that matter before bookkeeping and leaves equal values out", () => {
    expect(notable(comparisons).map((c) => c.id)).toEqual(["c:2", "c:9", "c:1"]);
    expect(tally(comparisons)).toEqual({ changed: 2, different: 1, equal: 6 });
  });
});
