import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { findingSchema } from "@/lib/sil.schema";
import { findingToExport, readReportBundle, verifyAuditDigest } from "@/lib/sil.report";
import { emptyInquiryLog, inquiryStatus, matchesInquiryAgent, mergeInquiry, readInquiryLog, rememberInquiryFinding, reviewInquiry } from "@/lib/sil.inquiry";

const store = vi.hoisted(() => { const state: { value: unknown } = {value: undefined}; return state; });
vi.mock("@/lib/engine/store", () => ({ readValue: async () => store.value, writeValue: async (_key: string, value: unknown) => { store.value = value; } }));
const fixture = (name: string) => findingSchema.parse(JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8")));
const finding = fixture("inquiry");
const followup = fixture("full-check");
vi.stubGlobal("crypto", webcrypto);
beforeEach(() => { store.value = undefined; });

describe("native inquiry audit and review", () => {
  it("matches visible saved inquiry text without changing its evidence", () => {
    const item = finding.inquiry?.inquiries[0];
    if (!item) throw new Error("Missing fixture inquiry");
    const named = { ...item, open_question: "What did the Example Agent publisher record?" };
    expect(matchesInquiryAgent(named, "  EXAMPLE   AGENT ")).toBe(true);
    expect(matchesInquiryAgent(named, "unrelated platform")).toBe(false);
    expect(matchesInquiryAgent(named, named.origin_id)).toBe(false);
    expect(matchesInquiryAgent(named, "   ")).toBe(true);
    expect(named.loss_claimed).toBe(false);
  });
  it("checks the separate inquiry digest and survives report export/import", async () => {
    expect(await verifyAuditDigest(finding)).toBe(true);
    expect(readReportBundle(JSON.stringify(findingToExport(finding)))?.finding.inquiry).toEqual(finding.inquiry);
    const changed = structuredClone(finding);
    if (!changed.inquiry?.inquiries[0]) throw new Error("Missing fixture inquiry");
    changed.inquiry.inquiries[0].hypothesis = "altered";
    expect(await verifyAuditDigest(changed)).toBe(false);
  });
  it("rejects dangling evidence references and misleading counts", () => {
    const changed = structuredClone(finding);
    if (!changed.inquiry?.inquiries[0]) throw new Error("Missing fixture inquiry");
    changed.inquiry.inquiries[0].evidence_refs.push("nonexistent");
    expect(findingSchema.safeParse(changed).success).toBe(false);
    changed.inquiry.inquiries[0].evidence_refs.pop();
    changed.inquiry.candidates++;
    expect(findingSchema.safeParse(changed).success).toBe(false);
  });
  it("deduplicates unchanged inquiries and preserves negative outcomes and review history", async () => {
    await rememberInquiryFinding(finding);
    const first = await readInquiryLog();
    const item = first.entries.find(e => e.item.subject === followup.evidence[0]?.record);
    if (!item) throw new Error("Missing matching subject");
    await reviewInquiry(item.item.id, "unconfirmed", "The current evidence does not settle it");
    await reviewInquiry(item.item.id, "deferred", "Wait for the next dated revision");
    await expect(reviewInquiry(item.item.id, "refuted", "No evidence")).rejects.toThrow();
    await reviewInquiry(item.item.id, "refuted", "Reviewer compared the separate result", followup);
    await rememberInquiryFinding(finding);
    const after = await readInquiryLog();
    const entry = after.entries.find(e => e.item.id === item.item.id);
    if (!entry) throw new Error("Missing entry");
    expect(inquiryStatus(entry)).toBe("refuted");
    expect(entry.history.map(e => e.status)).toEqual(["open", "unconfirmed", "deferred", "refuted"]);
    expect(after.entries.length).toBe(first.entries.length);
    expect(entry.item.loss_claimed).toBe(false);
    expect(after.findings).toHaveLength(2);
    await reviewInquiry(item.item.id, "confirmed", "Separate reviewer assessment", followup);
    expect(inquiryStatus((await readInquiryLog()).entries.find(e => e.item.id === item.item.id) ?? entry)).toBe("confirmed");
  });
  it("preserves reviews across a repeated hypothesis in a different run", () => {
    const first = mergeInquiry(emptyInquiryLog, finding);
    const other = structuredClone(finding);
    other.run_id = "other";
    const merged = mergeInquiry(first, other);
    expect(merged.entries.length).toBe(first.entries.length);
    expect(merged.findings.length).toBe(2);
  });
});
