import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { findingToMarkdown } from "@/lib/sil.report";
import { findingSchema, type Comparison } from "@/lib/sil.schema";
import { staleDays, staleText } from "@/lib/sil.stale";

const finding = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/full-check.json", "utf8")));
/** The issue from the fixture: written before the change of 25 January, read at the given moment. */
function issue(read: string, written = "2030-01-10T00:00:00Z"): Comparison {
  const found = finding.comparisons.find((c) => c.result === "earlier_value_shown");
  if (!found) throw new Error("the fixture holds no earlier value");
  return { ...found, panels: found.panels.map((p, i) => (i === 0 ? p : { ...p, effective_at: written, observed_at: read })) };
}

describe("how long an old value stayed", () => {
  it("counts whole days from the change to the moment it was read", () => {
    expect(staleDays(issue("2030-04-09T09:00:00Z"))).toBe(74);
    expect(staleText(issue("2030-04-09T09:00:00Z"))).toBe("The old value was still there at least 74 days after the source changed it.");
    expect(staleText(issue("2030-01-26T09:00:00Z"))).toContain("at least 1 day after");
    expect(staleText(issue("2030-01-25T12:00:00Z"))).toBeNull();
  });
  it("says nothing when the dates do not support it", () => {
    expect(staleDays(issue("2030-01-20T00:00:00Z"))).toBeNull();
    expect(staleDays(issue("2030-04-09T09:00:00Z", "2030-02-20T00:00:00Z"))).toBeNull();
    for (const c of finding.comparisons.filter((x) => x.result !== "earlier_value_shown")) expect(staleDays(c)).toBeNull();
  });
  it("is in the report as well", () => {
    const old = issue("2030-04-09T09:00:00Z");
    expect(findingToMarkdown({ ...finding, comparisons: finding.comparisons.map((c) => (c.id === old.id ? old : c)) })).toContain("at least 74 days after the source changed it");
  });
});
