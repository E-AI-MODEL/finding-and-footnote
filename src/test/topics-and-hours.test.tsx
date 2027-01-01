import { describe, expect, it } from "vitest";

import { brief } from "@/lib/sil.brief";
import { followUps, periodText, repeatRun, scopeQuery } from "@/lib/sil.format";
import { plainQuestion } from "@/lib/sil.plain";
import { scopeParts } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import { agentTraceSchema, traceOutcome } from "@/lib/sil.trace";
import inquiryRaw from "./fixtures/inquiry.json";

const inquiry = findingSchema.parse(inquiryRaw);
const scope = { ...inquiry.scope, window_days: 1, window_hours: 12 };

describe("a period of 12 hours", () => {
  it("is named in hours and starts again as 12 hours, never as a whole day", () => {
    expect(periodText(scope)).toBe("last 12 hours");
    expect(scopeParts(scope)).toContain("last 12 hours");
    expect(repeatRun(scope)).toEqual({ question: "", inquiryDays: 0.5 });
    expect(repeatRun({ ...scope, mode: "topic" })?.question).toContain("last 12 hours");
    expect(repeatRun({ ...inquiry.scope, window_days: 1 })).toEqual({ question: "", inquiryDays: 1 });
    expect(repeatRun({ ...inquiry.scope, window_days: 2 })).toBeNull();
    for (let hour=1;hour<24;hour++) {
      expect(repeatRun({...scope,window_hours:hour})).toEqual({question:"",inquiryDays:hour/24});
    }
  });
  it("passes the strict check of a result", () => {
    expect(findingSchema.shape.scope.safeParse(scope).success).toBe(true);
    expect(findingSchema.shape.scope.safeParse({ ...scope, window_hours: 0 }).success).toBe(false);
  });
});

describe("exploited now", () => {
  const asked = { ...inquiry.scope, mode: "topic", focus: ["listed as exploited by CISA"], fields: ["exploited"], window_days: 30 };
  it("can be repeated, and is not offered as a field of one record", () => {
    expect(scopeQuery(asked)).toBe("exploited now");
    expect(followUps({ ...asked, fields: [], focus: [], identifiers: ["CVE-2030-12345"] }).some((f) => f.query.includes("exploited"))).toBe(false);
  });
  it("says that it is not a full list of zero-days", () => {
    expect(brief({ ...inquiry, scope: asked }).uncertain[0]).toContain("Nobody keeps a full list of zero-days");
    expect(brief(inquiry).uncertain.join(" ")).not.toContain("zero-day");
  });
});

describe("words without jargon", () => {
  it("turns the engine's field name into a sentence", () => {
    expect(plainQuestion("What explains the recorded change in CVE-2026-159194 / adp_containers between 2026-12-24T02:00:00+00:00 and 2026-12-24T16:00:00+00:00?")).toBe("Another party than the maker changed its part of CVE-2026-159194 on 24 December 2026. What did it change?");
  });
  it("starts the first screen with a plain question", () => {
    expect(brief(inquiry).next.join(" ")).not.toContain("What explains the recorded change in");
  });
});

describe("the outcome of an Agent Trace", () => {
  it("counts every step once and keeps the lines when nothing was found", () => {
    const step = { id: "s", at: null, stage: "action", kind: "action", headline: "6 parties and 1 likely automatic run left a trace in CVE-2030-1", note: "", reason: null, facts: [], source: "x", url: null, place: "y", sha256: null, raw: null, questions: [] };
    const steps = agentTraceSchema.shape.steps.parse(["observed", "inferred", "inferred", "not_established"].map((state) => ({ ...step, state })));
    const made = traceOutcome({ steps, questions: [] });
    expect(made.headline).toContain("left a trace in CVE-2030-1");
    expect(made.rows.map((r) => [r.label, r.text.split(" ")[0]])).toEqual([["Observed", "1"], ["Likely", "2"], ["Missing", "1"], ["Open", "No"]]);
  });
});
