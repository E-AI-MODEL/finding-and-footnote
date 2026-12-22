import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { PAGES, STATE, agentTraceSchema, traceToMarkdown } from "@/lib/sil.trace";

const trace = agentTraceSchema.parse(JSON.parse(readFileSync("src/test/fixtures/agent-trace.json", "utf8")));

describe("Agent Trace", () => {
  it("shows that a blocked source and an active agent can both be true", () => {
    expect([trace.verdict?.access_state, trace.verdict?.agent_state]).toEqual(["observed", "observed"]);
    expect(trace.verdict?.both).toMatch(/^Both are true in this log\./);
  });
  it("exports every step, value, line and question with the words of the screen", () => {
    const text = traceToMarkdown(trace);
    for (const step of trace.steps) {
      expect(text).toContain(step.headline);
      expect(text).toContain(`- Status: ${STATE[step.state]}`);
      if (step.raw) expect(text).toContain(step.raw);
      for (const fact of step.facts) expect(text).toContain(`- ${fact.label}: ${fact.value} (${fact.observation})`);
    }
    for (const q of trace.questions) expect(text).toContain(q.question);
    expect(text).toContain("This is an invented example.");
    expect(text).toContain(trace.journal.head);
  });
  it("ties every question to a step", () => {
    const used = new Set(trace.steps.flatMap((step) => step.questions));
    expect(trace.questions.every((q) => used.has(q.id))).toBe(true);
  });
  it("offers exactly the pages that the engine reads", () => {
    const source = readFileSync("backend/sil_explorer/agent_docs.py", "utf8");
    const watch = source.slice(source.indexOf("WATCH = {"), source.indexOf("PUBLISHERS = {"));
    expect(PAGES.map(([id]) => id).toSorted()).toEqual([...watch.matchAll(/^ {4}"([^"]+)": \(/gm)].map((m) => m[1] ?? "").toSorted());
  });
});
