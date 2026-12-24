import { describe, expect, it } from "vitest";

import { ask, passagesOf } from "@/lib/sil.ask";
import { brief } from "@/lib/sil.brief";
import { goldText, otherChains, silentGaps } from "@/lib/sil.gold";
import { findingForAssistant } from "@/lib/sil.handoff";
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
    for (const part of ["### Other facts followed over the chain", "#### Silently missing: The CVE record", "CVE record, its product list: Leaves it out.", "The maker last changed its part on 26 May 2022", "- Still open: Which copies and tools", "- Seed: ", "It is a question, not a mistake that was proven"]) expect(text).toContain(part);
    expect(readReport(JSON.stringify(findingToExport(finding)))?.chains).toEqual(finding.chains);
  });

  it("stands in the chain with the condition it misses, and not as a changed fact", () => {
    expect(finding.gold).toBeUndefined();
    expect(goldText(finding)).toContain("No changed fact could be followed");
    expect(goldText(finding)).toContain("One silent gap stands in the chain below.");
    expect(otherChains(finding)[0]?.subject).toBe("products");
    expect(findingToMarkdown(finding)).toContain(`- No golden nugget: ${silentGaps(finding)[0]?.missing ?? "?"}`);
  });

  it("leads neither above a real difference nor when there is none", () => {
    const full = findingSchema.parse(rawFull);
    expect(brief({ ...full, chains: finding.chains }).headline).toBe(brief(full).headline);
    expect(brief(full).uncertain.join(" ")).not.toContain("silently missing");
  });

  it("is named once when it is a golden nugget", () => {
    const [c] = finding.chains ?? [];
    if (!c) throw new Error("fixture without a chain");
    const nugget = { id: "g:1", chain: c.id, kind: "omission" as const, record: c.record, title: c.title, why: "", otherwise: "", known: "", next: "", stopped: 2, trail: c.follow_up?.trail ?? [] };
    const with_ = findingSchema.parse({ ...finding, chains: [{ ...c, missing: null }], gold: [nugget] });
    expect(silentGaps(with_)).toEqual([]);
    expect(brief(with_).found.filter((line) => line.includes(title))).toEqual([`Golden nugget: ${title}`]);
  });

  it("is found from the Evidence Vault and explained to an AI assistant", () => {
    expect(ask("CVE-2022-26771 product list", passagesOf(finding, finding.run_id)).hits.some((h) => h.kind === "Fact over the chain")).toBe(true);
    expect(findingForAssistant(finding)).toContain('"Silently missing" is a step of the chain');
  });

  it("is absent when nothing is missing", () => {
    expect(findingToMarkdown(findingSchema.parse(rawFull))).not.toContain("Silently missing");
  });
});
