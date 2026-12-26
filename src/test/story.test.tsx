// The readable account in the browser: it leads the result, stays bound to its evidence, and older files still open.
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { StoryView } from "@/components/sil/StoryView";
import { brief } from "@/lib/sil.brief";
import { emptyInquiryLog, inquiryStatus, mergeInquiry, reviewChoices } from "@/lib/sil.inquiry";
import { topQuestions } from "@/lib/sil.plain";
import { findingToExport, findingToMarkdown, readReportBundle, sealed, verifyAuditDigest, verifyProjection } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import rawInquiry from "./fixtures/inquiry.json";
import rawOld from "./fixtures/publications.json";
import raw from "./fixtures/story.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a> }));
const finding = findingSchema.parse(raw);

describe("what happened", () => {
  it("leads the result with what changed in meaning, not with the name of a field", () => {
    expect(brief(finding).headline).toBe("For 12 days, the CVE record of CVE-2026-134923 said that packages are affected without naming the versions.");
    expect(finding.conclusion?.sentence).toContain("changed");
  });
  it("shows every step with its source, and says once what public sources do not show", () => {
    render(<StoryView at="2026-12-26T10:36:00Z" finding={finding} />);
    expect(screen.getByText(/went from affected to not affected/)).toBeTruthy();
    expect(screen.getAllByText(/is not in public sources/)).toHaveLength(1);
    const text = findingToMarkdown(finding);
    expect(text.indexOf("### What happened")).toBeLessThan(text.indexOf("### What was found"));
    expect(text.split("is not in public sources")).toHaveLength(2);
  });
  it("cannot be changed without breaking the checksum", async () => {
    expect(await verifyAuditDigest(finding)).toBe(true);
    const other = structuredClone(finding);
    const [first] = other.stories ?? [];
    if (first) first.title = "Proven loss";
    expect(await verifyAuditDigest(other)).toBe(false);
  });
  it("binds the readable part of a file to the evidence below it", async () => {
    const text = JSON.stringify(await sealed(findingToExport(finding)));
    expect(readReportBundle(text)).not.toBeNull();
    expect(await verifyProjection(text)).toBe(true);
    expect(await verifyProjection(text.replace('"limitations":[', '"limitations":["Nothing",'))).toBe(false);
    // A file from before this checksum existed.
    expect(await verifyProjection(JSON.stringify(findingToExport(findingSchema.parse(rawOld))))).toBe(true);
  });
});

describe("a question that a fixed rule could answer", () => {
  const base = findingSchema.parse(rawInquiry), report = base.inquiry, item = report?.inquiries[0];
  if (!report || !item) throw new Error("Missing fixture inquiry");
  const answered = { ...item, status: "answered" as const, answer: "The CVE record had it first." };
  it("does not stand among the questions to start with, and keeps its answer on the board", () => {
    expect(topQuestions([answered], new Set())).toHaveLength(0);
    const [entry] = mergeInquiry(emptyInquiryLog, { ...base, inquiry: { ...report, inquiries: [answered] } }).entries;
    expect(entry && inquiryStatus(entry)).toBe("answered");
    expect(entry?.history[0]?.note).toBe("The CVE record had it first.");
  });
  it("is no choice for a reviewer", () => expect(reviewChoices).not.toContain("answered"));
});
