import { describe, expect, it } from "vitest";

import { brief } from "@/lib/sil.brief";
import { goldText, silentGaps } from "@/lib/sil.gold";
import { copySummary, findingToExport, findingToMarkdown, readReport } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import rawFull from "./fixtures/full-check.json";
import raw from "./fixtures/silent.json";

describe("a silent gap", () => {
  const finding = findingSchema.parse(raw);
  const title = "The CVE record of CVE-2022-26771 names iPadOS, iOS and tvOS in its text and leaves them out of its product list. The same gap stands in EUVD.";

  it("stands in the summary and every export, although nothing changed", () => {
    expect(silentGaps(finding).map((c) => c.title)).toEqual([title]);
    expect(brief(finding).headline).toBe(title);
    expect(brief(finding).found).toContain(`Silently missing: ${title}`);
    expect(copySummary(finding)).toContain(`Silently missing: ${title}`);
    const text = findingToMarkdown(finding);
    for (const part of ["### Silently missing", "CVE record, its product list: Leaves it out.", "The maker last changed its part on 26 May 2022", "- Still open: Which copies and tools", "- Seed: ", "It is a question, not a mistake that was proven"]) expect(text).toContain(part);
    expect(readReport(JSON.stringify(findingToExport(finding)))?.chains).toEqual(finding.chains);
  });

  it("is not called a golden nugget and not counted as a changed fact", () => {
    expect(finding.gold).toBeUndefined();
    expect(goldText(finding)).toContain("No changed fact could be followed");
    expect(findingToMarkdown(finding)).not.toContain(`- No golden nugget: ${silentGaps(finding)[0]?.missing ?? "?"}`);
  });

  it("leads neither above a real difference nor when there is none", () => {
    const full = findingSchema.parse(rawFull);
    expect(brief({ ...full, chains: finding.chains }).headline).toBe(brief(full).headline);
    expect(brief(full).uncertain.join(" ")).not.toContain("silently missing");
  });

  it("is absent when nothing is missing", () => {
    expect(findingToMarkdown(findingSchema.parse(rawFull))).not.toContain("Silently missing");
  });
});
