import { describe, expect, it } from "vitest";

import { passagesOf } from "@/lib/sil.ask";
import { brief } from "@/lib/sil.brief";
import { goldText } from "@/lib/sil.gold";
import { findingForAssistant } from "@/lib/sil.handoff";
import { endedText, OUTCOME, runStateText } from "@/lib/sil.labels";
import { copySummary, findingToExport, findingToMarkdown, readReport } from "@/lib/sil.report";
import { findingSchema, statusSchema } from "@/lib/sil.schema";
import rawFull from "./fixtures/full-check.json";
import raw from "./fixtures/gold.json";
import rawInquiry from "./fixtures/inquiry.json";
import rawOrigin from "./fixtures/origin.json";

const run = (state: string, outcome: string, available = false) =>
  statusSchema.parse({
    id: "a".repeat(32), state, phase: "fetching", phase_label: "Fetching records", cancel_requested: false, started_at: null, updated_at: null, created_at: "2030-01-01T00:00:00.000Z",
    scope: { mode: "identifier", identifiers: ["CVE-2030-12345"], focus: [], keywords: [], fields: [], publishers: [], directed: false, window_days: 30 },
    progress: { requests: 1, round: 1, records: 0, comparisons: 0 }, partial_available: available, final_available: false, outcome,
  });

describe("golden nuggets", () => {
  const finding = findingSchema.parse(raw);

  it("lead the summary and every export, with both sides and the trail of the engine", () => {
    const title = finding.gold?.[0]?.title ?? "none";
    expect(brief(finding).found[0]).toBe(`Golden nugget: ${title}`);
    expect(copySummary(finding)).toContain(`Golden nugget: ${title}`);
    const text = findingToMarkdown(finding);
    for (const part of ["### Golden nuggets", "- A change that stopped along the way.", "- N08 Threat and severity, CISA KEV (GitHub mirror): Changed here.", "- N07 Enrichment, NVD: Stopped here", "- Amplification: one change stopped at more than one place.", "on its own systems: not seen", "- Gap: ", "- Seed: ", "- Does anyone know: Does a public issue", "journal gap:"]) expect(text).toContain(part);
    expect(text.indexOf("### Golden nuggets")).toBeLessThan(text.indexOf("### Unusual text"));
    expect(findingForAssistant(finding)).toContain("Loss, harm or effect on people is a separate claim");
    expect(passagesOf(finding, "r").some((p) => p.kind === "Golden nugget" && p.text.startsWith(title))).toBe(true);
  });

  it("survive a saved report, and a report in which one was changed does not open", () => {
    const bundle = JSON.stringify(findingToExport(finding));
    expect(readReport(bundle)?.gold).toEqual(finding.gold);
    const planted = JSON.stringify({ ...findingToExport(finding), gold: [{ ...finding.gold?.[0], title: "Something else" }] });
    expect(readReport(planted)).toBeNull();
    // A nugget without its chain is refused, and so is a chain that claims one that is not there.
    expect(findingSchema.safeParse({ ...finding, chains: [] }).success).toBe(false);
    expect(findingSchema.safeParse({ ...finding, gold: undefined }).success).toBe(false);
  });

  it("show the other facts that were followed, with the reason they are none", () => {
    const text = findingToMarkdown(findingSchema.parse(rawFull));
    expect(text).toContain("### Other facts followed over the chain");
    expect(text).toMatch(/- No golden nugget: .+/);
  });

  it("are not made from unusual text, a catalogue entry or a changed page", () => {
    const inquiry = findingSchema.parse(rawInquiry);
    expect(inquiry.nuggets?.length).toBeGreaterThan(0);
    expect(inquiry.gold).toBeUndefined();
    expect(JSON.stringify(brief(inquiry))).not.toContain("Golden nugget");
    expect(goldText(inquiry)).toMatch(/^No golden nugget in this run\./);
    expect(goldText(findingSchema.parse(rawFull))).toMatch(/^No golden nugget in this run\./);
  });
});

describe("a possible origin", () => {
  it("is named with its date and its limit in the report and the JSON", () => {
    const finding = findingSchema.parse(rawOrigin);
    expect(findingToMarkdown(finding)).toMatch(/- Possible origin: CVE-2030-12345 gained the same reference in its CVE record on .+ added by Third-Party-ADP, before the advisory did\. That the advisory took it from there is not proven\./);
    expect(JSON.stringify(findingToExport(finding))).toContain("possible_origin");
    expect(findingToMarkdown(finding)).toContain("- A party that nobody names.");
  });
});

describe("a run that was cut off", () => {
  it("says that the page went away, not that the check failed", () => {
    expect(endedText(run("interrupted", "backend_error")).title).toBe("Interrupted");
    expect(runStateText(run("interrupted", "backend_error"))).toBe("Interrupted");
    expect(endedText(run("failed", "backend_error"))).toEqual(OUTCOME.backend_error);
  });

  it("does not point to a result that is not there", () => {
    expect(endedText(run("interrupted", "timeout")).text).toContain("before there was a result");
    expect(endedText(run("interrupted", "timeout", true))).toEqual(OUTCOME.timeout);
  });
});
