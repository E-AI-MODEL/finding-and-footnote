import { describe, expect, it } from "vitest";

import { highAlerts } from "@/lib/sil.alert";
import { brief } from "@/lib/sil.brief";
import { findingForAssistant } from "@/lib/sil.handoff";
import { copySummary, findingToExport, findingToMarkdown, readReport } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import raw from "./fixtures/nugget.json";

describe("unusual text", () => {
  const finding = findingSchema.parse(raw);
  const nugget = finding.inquiry?.inquiries.find((q) => q.origin.startsWith("nugget_"));

  it("ask first whether others noticed, then why it matters, then what makes it harmless", () => {
    expect(nugget?.open_question).toMatch(/^Are we the only ones who noticed/);
    expect(nugget?.hypothesis).toMatch(/^Status: .+ Others: .+ Why it matters: .+ Harmless if: .+$/s);
    expect(nugget?.loss_claimed).toBe(false);
  });

  it("are reported in full in every export, a key included", () => {
    const key = /ghp_\w+/.exec(finding.nuggets?.[0]?.passage ?? "")?.[0] ?? "";
    expect(key).toHaveLength(40);
    expect(brief(finding).found[0]).toMatch(/^Exploited according to CISA: CVE-2030-12345 .*Due date for US federal agencies/);
    expect(brief(finding).found[1]).toContain("To check: something that looks like a working key");
    for (const text of [findingToMarkdown(finding), findingForAssistant(finding), JSON.stringify(findingToExport(finding))]) expect(text).toContain(key);
    expect(findingToMarkdown(finding)).toContain("### Unusual text");
  });

  it("ask for a check as the first thing in every export", () => {
    expect(findingToMarkdown(finding).startsWith("> # TO CHECK, NOT CONFIRMED YET")).toBe(true);
    expect(findingForAssistant(finding).startsWith("> # TO CHECK, NOT CONFIRMED YET")).toBe(true);
    expect(copySummary(finding).startsWith("TO CHECK, NOT CONFIRMED YET")).toBe(true);
    expect(Object.keys(findingToExport(finding)).slice(0, 2)).toEqual(["schema", "high_alert"]);
  });

  it("name the finds that raise no alarm, and show their passage", () => {
    const calm = { ...finding, nuggets: finding.nuggets?.map((n) => ({ ...n, status: "likely_harmless" as const, status_reason: "It holds “example”." })) };
    // A find that is probably harmless is named with its passage, but it is no alarm. A doubtful one still is.
    expect(highAlerts(calm)).toEqual([]);
    expect(highAlerts({ nuggets: finding.nuggets?.map((n) => ({ ...n, status: "uncertain" as const })) })).toHaveLength(finding.nuggets?.length ?? 0);
    const code = { ...calm, nuggets: calm.nuggets?.map((n) => ({ ...n, kind: "nugget_code" as const })) };
    expect(highAlerts(code)).toEqual([]);
    expect(findingToMarkdown(calm)).toContain("Status: Probably harmless. It holds “example”.");
    expect(findingToMarkdown(calm)).toContain(finding.nuggets?.[0]?.passage ?? "none");
    expect(copySummary(code)).toContain("1 other find");
  });

  it("survive a saved report, and a report with another address in them does not open", () => {
    const bundle = JSON.stringify(findingToExport(finding));
    expect(readReport(bundle)?.nuggets).toEqual(finding.nuggets);
    expect(readReport(bundle.replaceAll("https://github.com/example/alerts/issues/7", "https://elsewhere.example.org/x"))).toBeNull();
  });
});
