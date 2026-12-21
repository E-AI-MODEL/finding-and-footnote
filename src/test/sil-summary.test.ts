import { describe, expect, it } from "vitest";

import type { Comparison, Panel } from "@/lib/sil.schema";
import { groupComparisons, keyFacts, notable, referenceChanges, tally, terminologyOnly, timeline, versionRows, vulnerabilityName } from "@/lib/sil.summary";

function panel(role: string, publisher: string, value: string, published: string | null = null): Panel {
  return { role, publisher, channel: "x", record: "CVE-2021-44228", value, value_present: value !== "", published_at: published, effective_at: null, observed_at: null, url: `https://example.org/${role}`, evidence_ref: null };
}

function comparison(id: string, kind: Comparison["kind"], result: Comparison["result"], field: string, values: [string, string], relevant = true): Comparison {
  const roles = kind === "revision" ? ["earlier", "later"] : ["source", "later"];
  return {
    id, kind, result, field, field_label: field, record: "CVE-2021-44228", relevant,
    relation: { type: "compared", directed: false, label: "", documentation: null, edge: null },
    panels: [panel(roles[0] ?? "a", "CISA KEV (GitHub mirror)", values[0], "2021-12-10T15:19:00+00:00"), panel(roles[1] ?? "b", "NVD", values[1], "2021-12-10T16:18:00+00:00")],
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
  it("leads with the facts the sources record", () => {
    const facts = keyFacts({ comparisons });
    expect(facts.map((f) => [f.label, f.value])).toEqual([
      ["Severity", "Critical"],
      ["Actively exploited", "Yes, on CISA KEV since 10 December 2021"],
      ["Remediation due date", "24 December 2021"],
      ["Status", "Active"],
    ]);
    expect(facts[0]?.source).toBe("CISA KEV (GitHub mirror)");
    expect(vulnerabilityName({ comparisons })).toBe("Apache Log4j2 RCE");
  });

  it("uses the newest value of a changed field, never the old one", () => {
    const facts = keyFacts({ comparisons: [comparison("c:9", "revision", "changed", "due_date", ["2021-12-20", "2021-12-24"])] });
    expect(facts.map((f) => f.value)).toEqual(["24 December 2021"]);
  });

  it("flags a fact the sources do not agree on", () => {
    const facts = keyFacts({ comparisons: [comparison("c:6", "lineage", "different", "severity", ["critical", "high"])] });
    expect(facts[0]?.differs).toBe(true);
  });

  it("shows Active for an advisory no source has withdrawn, and the date once one has", () => {
    const active = keyFacts({ comparisons: [comparison("c:7", "lineage", "equal", "withdrawn_at", ["null", "null"])] });
    expect(active.map((f) => [f.label, f.value, f.badge])).toEqual([["Status", "Active", true]]);
    const gone = keyFacts({ comparisons: [comparison("c:7", "lineage", "different", "withdrawn_at", ["2026-03-01T00:00:00+00:00", "null"])] });
    expect(gone.map((f) => f.value)).toEqual(["Withdrawn 1 March 2026"]);
  });

  it("puts changes that matter before bookkeeping and leaves equal values out", () => {
    expect(notable(comparisons).map((c) => c.id)).toEqual(["c:2", "c:9", "c:1"]);
    expect(tally(comparisons)).toEqual({ changed: 2, different: 1, equal: 6, terminology: 0 });
  });
});

describe("kinds of difference", () => {
  const medium = comparison("c:20", "lineage", "different", "severity", ["medium", "moderate"]);
  const real = comparison("c:21", "lineage", "different", "severity", ["medium", "high"]);

  it("treats medium against moderate as terminology, not as a conflicting severity", () => {
    expect(terminologyOnly(medium)).toBe(true);
    expect(terminologyOnly(real)).toBe(false);
    const groups = groupComparisons([medium, real, ...comparisons]);
    expect(groups.terminology.map((c) => c.id)).toEqual(["c:20"]);
    expect(groups.discrepancies.map((c) => c.id)).toEqual(["c:21", "c:2"]);
    expect(groups.changes.map((c) => c.id)).toEqual(["c:9", "c:1"]);
    expect(keyFacts({ comparisons: [medium] })[0]?.differs).toBe(false);
    expect(keyFacts({ comparisons: [real] })[0]?.differs).toBe(true);
  });

  it("does not count a mention of the new value as an equal comparison", () => {
    const mention = comparison("c:99", "mention", "new_value_shown", "due_date", ["2030-01-01", "2030-01-01"]);
    expect(groupComparisons([mention]).equal).toEqual([]);
    expect(groupComparisons([mention]).other).toEqual([mention]);
  });
  it("keeps every comparison in exactly one group", () => {
    const all = [medium, real, ...comparisons];
    const groups = groupComparisons(all);
    expect(groups.discrepancies.length + groups.changes.length + groups.terminology.length + groups.equal.length + groups.other.length).toBe(all.length);
  });
});

describe("publication timeline", () => {
  it("orders sources by their own publication time and adds the KEV date", () => {
    const entries = timeline({ comparisons });
    expect(entries.map((e) => e.label)).toEqual(["CISA KEV added", "CISA KEV", "NVD"]);
    expect(entries[1]?.shown).toBe("15:19 UTC");
  });
});

describe("references and versions", () => {
  it("names the links a later version added and removed", () => {
    const before = '["ADVISORY https://nvd.nist.gov/a","WEB https://example.org/old"]';
    const after = '["ADVISORY https://nvd.nist.gov/a","WEB https://example.org/new"]';
    expect(referenceChanges(before, after)).toEqual({ added: ["https://example.org/new"], removed: ["https://example.org/old"] });
    expect(referenceChanges("sha256:abc", after)).toBeNull();
    expect(referenceChanges(before, '["ADVISORY https://nvd.nist.gov/a",…')).toBeNull();
  });

  it("lists affected versions as one table row per source and product", () => {
    const c: Comparison = {
      ...comparison("c:30", "side_by_side", "not_directly_comparable", "affected_versions", ["", ""]),
      panels: [
        { ...panel("a", "GitHub Advisory (API)", '[["npm","axios","< 0.31.0","0.31.0"],["npm","axios",">= 1.0.0, < 1.15.0","1.15.0"]]'), channel: "github-api" },
        { ...panel("b", "OSV.dev", '[["npm","axios",["{\\"introduced\\":\\"0\\"}","{\\"fixed\\":\\"0.31.0\\"}"]]]'), channel: "osv-api" },
      ],
    };
    expect(versionRows(c).map((r) => [r.source, r.range, r.fixed])).toEqual([
      ["GitHub Advisory (API)", "< 0.31.0", "0.31.0"],
      ["GitHub Advisory (API)", ">= 1.0.0, < 1.15.0", "1.15.0"],
      ["OSV.dev", "< 0.31.0", "0.31.0"],
    ]);
  });
});
