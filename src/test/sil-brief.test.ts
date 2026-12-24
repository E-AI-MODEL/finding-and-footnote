import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { ALWAYS, brief, cvssDifference } from "@/lib/sil.brief";
import { findingToMarkdown } from "@/lib/sil.report";
import { findingSchema, type Comparison, type Finding } from "@/lib/sil.schema";

const fixture = (name: string) => findingSchema.parse(JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8")));
const NAMES = ["full-check", "handover-valid", "handover-rejected", "source-limit", "inquiry"];

function withValues(finding: Finding, field: string, ...values: [string, string]): Comparison {
  const base = finding.comparisons.find((c) => c.kind === "plain" || c.kind === "lineage");
  if (!base) throw new Error("Missing comparison");
  return { ...base, field, field_label: "CVSS v3 vector", result: "different", panels: base.panels.map((p, i) => ({ ...p, publisher: i === 0 ? "EUVD" : "NVD", value: values[i] ?? "" })) };
}

describe("the first screen of a result", () => {
  it("stays short, and drops no line for length", () => {
    for (const name of NAMES) {
      const b = brief(fixture(name));
      expect(b.headline.length, name).toBeLessThanOrEqual(200);
      for (const items of [b.found, b.uncertain, b.next]) {
        expect(items.length, name).toBeGreaterThan(0);
        expect(items.length, name).toBeLessThanOrEqual(6);
      }
    }
  });

  it("counts every comparison exactly once", () => {
    for (const name of NAMES) {
      const f = fixture(name);
      const line = brief(f).found.find((text) => text.startsWith("Of ")) ?? "";
      const [total = 0, ...parts] = [...line.replace(/ Th(at|ose) change.*$/, "").matchAll(/\b\d+\b/g)].map(Number);
      expect(total, name).toBe(f.comparisons.length);
      expect(parts.reduce((sum, n) => sum + n, 0), name).toBe(total);
    }
  });

  it("names a source that was not checked, and never claims more than the finding", () => {
    const limited = brief(fixture("source-limit"));
    expect(limited.uncertain[0]).toBe("GitHub issues was not fully checked. Something may have been missed there.");
    expect(limited.next.join(" ")).toContain("Run the check again later");
    for (const name of NAMES) {
      const f = fixture(name);
      const text = JSON.stringify(brief(f));
      if (f.conclusion?.loss !== "candidate") expect(text, name).not.toContain("may be information loss");
      expect(text, name).not.toMatch(/proves|confirmed|vulnerable to/i);
    }
  });

  it("sums up many unread sources, and does not say that nothing was found when agent rules changed", () => {
    const f = fixture("inquiry");
    const q = f.inquiry?.inquiries[0];
    if (!f.inquiry || !q) throw new Error("Missing question");
    const coverage = ["A", "B", "C", "D"].map((publisher) => ({ publisher, state: "not_examined" as const, versions: 0, detail: "Unreachable" }));
    const b = brief({ ...f, nuggets: undefined, comparisons: [], coverage, inquiry: { ...f.inquiry, inquiries: [{ ...q, origin: "agent_rule_changed" }] } });
    expect(b.uncertain).toEqual(["A, B and 2 other sources were not fully checked. Something may have been missed there.", "A changed text does not show whether the product changed, or how an agent behaves."]);
    expect(b.next[0]).toContain("Start with this open question");
  });

  it("says in words what two CVSS vectors disagree on", () => {
    const f = fixture("full-check");
    const c = withValues(f, "cvss_v3_vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    expect(cvssDifference(c)).toBe("Scope is “changed” in EUVD and “unchanged” in NVD. The other 7 base metrics are the same.");
    expect(cvssDifference(withValues(f, "cvss_v3_vector", "CVSS:3.1/AV:N", "CVSS:3.1/AV:L"))).toBeNull();
    const top = { ...f, comparisons: [c], conclusion: f.conclusion && { ...f.conclusion, sentence: `They differ: ${c.panels[0]?.value ?? ""}`, trails: [c.id] } };
    expect(brief(top).headline).toBe(`EUVD and NVD show a different CVSS v3 vector for ${c.record}.`);
  });
});

describe("the readable report", () => {
  it("opens with the same summary as the page and leaves equal values to the table", () => {
    const f = fixture("full-check");
    const b = brief(f);
    const text = findingToMarkdown(f);
    for (const line of [b.headline, ...b.found, ...b.uncertain, ...b.next]) expect(text).toContain(line);
    expect(text.indexOf("### What you can do")).toBeLessThan(text.indexOf("### Full answer and scope"));
    expect(text).toContain(f.conclusion?.sentence);
    expect(text).toContain(ALWAYS);
    const equal = f.comparisons.filter((c) => c.result === "equal" && c.kind !== "side_by_side").length;
    if (equal < f.comparisons.length) expect(text).toContain(`${equal} equal comparisons are in the table above`);
    for (const e of f.evidence) if (e.sha256) expect(text).toContain(e.sha256);
  });
});
