// A fix that turned out not to be one: it leads every view, in plain words, and stays bound to its evidence.
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { brief } from "@/lib/sil.brief";
import { findingForAssistant } from "@/lib/sil.handoff";
import { newsRows } from "@/lib/sil.news";
import { copySummary, findingToExport, findingToMarkdown, readReport, verifyAuditDigest } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import raw from "./fixtures/news.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a> }));
const finding = findingSchema.parse(raw);
const TITLE = "Updated CPython to 3.12.15? It is still affected by CVE-2026-12345.";

describe("news", () => {
  it("is the first thing in every form of the result", () => {
    expect(brief(finding).headline).toBe(TITLE);
    for (const text of [findingToMarkdown(finding), findingForAssistant(finding)]) expect(text.startsWith(`> # HIGH ALERT: ${TITLE}`)).toBe(true);
    expect(copySummary(finding).startsWith(`HIGH ALERT: ${TITLE}`)).toBe(true);
  });
  it("says what happened, why it matters, who says so and what to do", () => {
    const [n] = finding.fixes ?? [];
    if (!n) throw new Error("no news");
    const rows = new Map(newsRows(n));
    expect(rows.get("Why it matters")).toContain("Rated medium (5.9) by PSF.");
    expect(rows.get("Who says so")).toMatch(/PSF, the author of the record, corrected it on 22 December 2026\. Also reported in psf\/advisory-database\./);
    expect(rows.get("What to do")).toContain("3.12.16");
    expect(new Map(newsRows({ ...n, exploited: null })).get("Why it matters")).not.toContain("CISA");
    expect(new Map(newsRows({ ...n, confirmed: [] })).get("Who says so")).toContain("No second source");
  });
  it("is a high alert only when a second source confirms it", () => {
    const { rerender } = render(<NewsView finding={finding} />);
    expect(screen.getByRole("alert", { name: "High alert" })).toBeTruthy();
    rerender(<NewsView finding={{ fixes: finding.fixes?.map((n) => ({ ...n, level: "news" as const, confirmed: [] })) }} />);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("region", { name: "News from one source" })).toBeTruthy();
  });
  it("survives a saved report and breaks the checksum when it is changed", async () => {
    expect(readReport(JSON.stringify(findingToExport(finding)))?.fixes).toEqual(finding.fixes);
    expect(await verifyAuditDigest(finding)).toBe(true);
    const other = structuredClone(finding);
    if (other.fixes?.[0]) other.fixes[0].title = "Everything is on fire";
    expect(await verifyAuditDigest(other)).toBe(false);
  });
});
