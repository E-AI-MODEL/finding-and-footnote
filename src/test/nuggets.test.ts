import { describe, expect, it } from "vitest";

import { highAlerts } from "@/lib/sil.alert";
import { brief } from "@/lib/sil.brief";
import { findingForAssistant } from "@/lib/sil.handoff";
import { copySummary, findingToExport, findingToMarkdown, readReport } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import raw from "./fixtures/nugget.json";

describe("golden nuggets", () => {
  const finding = findingSchema.parse(raw);
  const nugget = finding.inquiry?.inquiries.find((q) => q.origin.startsWith("nugget_"));

  it("ask first whether others noticed, then why it matters, then what makes it harmless", () => {
    expect(nugget?.open_question).toMatch(/^Are we the only ones who noticed/);
    expect(nugget?.hypothesis).toMatch(/^Others: .+ Why it matters: .+ Harmless if: .+$/s);
    expect(nugget?.loss_claimed).toBe(false);
  });

  it("are reported in full in every export, a key included", () => {
    const key = finding.nuggets?.[0]?.quote ?? "";
    expect(key).toMatch(/^ghp_/);
    expect(brief(finding).found[0]).toContain("Golden nugget: something that looks like a working key");
    for (const text of [findingToMarkdown(finding), findingForAssistant(finding), JSON.stringify(findingToExport(finding))]) expect(text).toContain(key);
    expect(findingToMarkdown(finding)).toContain("### Golden nuggets");
  });

  it("raise a high alert as the first thing in every export", () => {
    expect(findingToMarkdown(finding).startsWith("> # HIGH ALERT")).toBe(true);
    expect(findingForAssistant(finding).startsWith("> # HIGH ALERT")).toBe(true);
    expect(copySummary(finding).startsWith("HIGH ALERT")).toBe(true);
    expect(Object.keys(findingToExport(finding)).slice(0, 2)).toEqual(["schema", "high_alert"]);
    expect(highAlerts({ nuggets: finding.nuggets?.map((n) => ({ ...n, kind: "nugget_code" as const })) })).toEqual([]);
  });

  it("survive a saved report, and a report with another address in them does not open", () => {
    const bundle = JSON.stringify(findingToExport(finding));
    expect(readReport(bundle)?.nuggets).toEqual(finding.nuggets);
    expect(readReport(bundle.replaceAll("https://github.com/example/alerts/issues/7", "https://elsewhere.example.org/x"))).toBeNull();
  });
});
