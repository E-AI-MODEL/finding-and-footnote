// The layers of a result: an overview of at most five lines, each thing once, nothing lost in the whole list, and no answer that nobody gave.
import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { statusWord } from "@/components/sil/QuestionView";
import { runAgentTrace } from "@/lib/sil.engine";
import { itemsOf, MOST, topItems } from "@/lib/sil.items";
import { recordSchema } from "@/lib/engine/store";
import { findingSchema, statusSchema, type Finding } from "@/lib/sil.schema";
import { agentTraceSchema } from "@/lib/sil.trace";
import { topTraceItems, traceItems } from "@/lib/sil.trace.items";
import { clearTrace, previousTrace, startTrace, useTrace } from "@/lib/sil.trace.store";
import { groupComparisons } from "@/lib/sil.summary";
import early from "./fixtures/early.json";
import full from "./fixtures/full-check.json";
import gold from "./fixtures/gold.json";
import inquiry from "./fixtures/inquiry.json";
import marked from "./fixtures/marked.json";
import news from "./fixtures/news.json";
import silent from "./fixtures/silent.json";
import story from "./fixtures/story.json";
import rawProjects from "./fixtures/agent-trace-projects.json";

vi.mock("@/lib/sil.engine", () => ({ runAgentTrace: vi.fn(), listRuns: vi.fn(), getRunResult: vi.fn() }));
const all: [string, Finding][] = Object.entries({ early, full, gold, inquiry, marked, news, silent, story }).map(([name, raw]) => [name, findingSchema.parse(raw)]);
const trace = agentTraceSchema.parse(rawProjects);

describe.each(all)("the layers of %s", (_name, finding) => {
  const items = itemsOf(finding), top = topItems(items);
  it("show at most five things first", () => { expect(top.length).toBeLessThanOrEqual(MOST); });
  it("show each thing once", () => {
    expect(new Set(items.map((i) => i.key)).size).toBe(items.length);
    expect(new Set(top.map((i) => i.title)).size).toBe(top.length);
  });
  it("lose nothing in the whole list", () => {
    const keys = new Set(items.map((i) => i.key)), records = new Set(items.flatMap((i) => i.records.concat(i.body.type === "compare" ? i.body.rows.map((c) => c.record) : [])));
    for (const n of finding.fixes ?? []) expect(keys).toContain(`n-${n.id}`);
    for (const n of finding.gold ?? []) expect(keys).toContain(`g-${n.id}`);
    for (const c of [...groupComparisons(finding.comparisons).changes, ...groupComparisons(finding.comparisons).discrepancies]) expect(records).toContain(c.record);
    const texts = new Set(items.flatMap((i) => (i.body.type === "text" ? [i.body.nugget.question] : i.body.type === "question" ? [i.body.question.open_question] : [])));
    for (const q of finding.inquiry?.inquiries ?? []) expect(texts).toContain(q.open_question);
  });
});

describe("a follow-up", () => {
  it("keeps where it began, and older results without that still open", () => {
    const id = "a".repeat(32);
    const status = statusSchema.parse({ id, state: "finished", phase: "checking", phase_label: "Done", cancel_requested: false, started_at: null, updated_at: null, created_at: "2030-01-01T00:00:00Z", scope: { mode: "identifier", identifiers: ["CVE-2030-12345"], focus: [], keywords: [] }, progress: { requests: 1, round: 1, records: 1, comparisons: 1 }, partial_available: false, final_available: false, outcome: "completed" });
    const old = { id, created: 1, status, finding: null };
    expect(recordSchema.parse(old).origin).toBeUndefined();
    const origin = { run: "b".repeat(32), item: "q-1", title: "Why?" };
    expect(recordSchema.parse({ ...old, origin }).origin).toEqual(origin);
  });
  it("makes a question looked into, never answered", () => {
    expect(statusWord("open", true)).toBe("Looked into");
    expect(statusWord("open", false)).toBe("Open");
    expect(statusWord("refuted", true)).toBe("Refuted");
  });
});

describe("Agent Trace", () => {
  it("starts with at most five different things and holds every step and project in the list", () => {
    const items = traceItems(trace), top = topTraceItems(items);
    expect(items).toHaveLength(trace.steps.length + trace.projects.length);
    expect(top.length).toBeLessThanOrEqual(5);
    expect(new Set(top.map((i) => i.title)).size).toBe(top.length);
  });
  it("goes back to the trace before, without asking again", async () => {
    act(clearTrace);
    vi.mocked(runAgentTrace).mockResolvedValue({ ok: true, trace });
    const page = renderHook(() => useTrace());
    await act(() => startTrace({ example: null, log: null, page: "cve:CVE-2030-1" }));
    await act(() => startTrace({ example: null, log: null, page: "cve:CVE-2030-1@a/b" }));
    act(previousTrace);
    expect(page.result.current.request?.page).toBe("cve:CVE-2030-1");
    expect(page.result.current.trace).not.toBeNull();
    expect(runAgentTrace).toHaveBeenCalledTimes(2);
  });
});
