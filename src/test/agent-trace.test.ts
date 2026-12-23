import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { compactLog, cveId, PAGES, PUBLISHERS, repoName, STATE, agentTraceSchema, traceToMarkdown } from "@/lib/sil.trace";

const read = (name: string) => agentTraceSchema.parse(JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8")));
const trace = read("agent-trace");
const eaiwork = read("agent-trace-eaiwork");

describe("Agent Trace", () => {
  it("shows that a blocked source and an active agent can both be true", () => {
    expect([trace.verdict?.access_state, trace.verdict?.agent_state]).toEqual(["observed", "observed"]);
    expect(trace.verdict?.both).toMatch(/^Both are true in this log\./);
  });
  it("exports every step, value, line and question with the words of the screen", () => {
    const text = traceToMarkdown(trace);
    for (const step of trace.steps) {
      expect(text).toContain(step.headline);
      expect(text).toContain(`- ${STATE[step.state]}, `);
      if (step.raw) expect(text).toContain(step.raw);
      for (const fact of step.facts) expect(text).toContain(`${fact.label}: ${fact.value}`);
    }
    for (const q of trace.questions) expect(text).toContain(q.question);
    expect(text).toContain("Invented example.");
    expect(text).toContain(trace.journal.head);
  });
  it("names each source once and says what it shortens", () => {
    const text = traceToMarkdown(eaiwork);
    expect(text.split(eaiwork.inputs[0]?.sha256 ?? "none")).toHaveLength(2);
    expect(text).toMatch(/- Entry: \d+ characters, in full in the JSON export/);
    expect(text).toContain("Journal references per value and per question are in the JSON export.");
  });
  it("tells what a log cannot show from what it did not record", () => {
    expect(eaiwork.steps.filter((s) => s.reason === "not_observable").map((s) => s.headline)).toEqual(["Whether new work was refused cannot be seen in this log."]);
    expect(eaiwork.inputs[0]?.chain).toEqual({ state: "intact", line: null, from_start: true });
  });
  it("writes a compact log that is much shorter; the backend tests read the same file again", () => {
    const original = readFileSync("src/data/agent-trace-eaiwork.jsonl", "utf8");
    expect(compactLog(eaiwork)).toBe(readFileSync("src/test/fixtures/agent-trace-compact.csv", "utf8"));
    expect(compactLog(eaiwork).length).toBeLessThan(original.length / 4);
  });
  it("keeps a value from running as a formula in a spreadsheet", () => {
    const first = trace.steps[0];
    if (!first) throw new Error("Missing step");
    const facts = first.facts.map((f) => (f.field === "action" ? { ...f, value: '=1+1,"x"' } : f));
    expect(compactLog({ ...trace, steps: [{ ...first, facts }] })).toContain(`"'=1+1,""x"""`);
  });
  it("takes only the owner and the name from an address", () => {
    for (const typed of ["acme/tool", "github.com/acme/tool", "https://github.com/acme/tool.git", " https://www.github.com/acme/tool/pull/7?x=1#top "]) expect(repoName(typed), typed).toBe("acme/tool");
    for (const typed of ["", "acme", "https://example.com/acme/tool", "acme/..", "acme/../user", "acme/to ol", "https://github.com.evil.example/acme/tool"]) expect(repoName(typed), typed).toBeNull();
  });
  it("tells work on GitHub from lines of a log", () => {
    const repo = read("agent-trace-repo");
    expect(compactLog(repo).trim().split("\n")).toHaveLength(1);
    const text = traceToMarkdown(repo);
    expect(text).toContain("## What the rules cover");
    expect(text).toContain("Public repository: acme/tool, work on GitHub");
    for (const step of repo.steps) for (const fact of step.facts) expect(text).toContain(fact.value);
  });
  it("lists every linked source with what was read of it", () => {
    const linked = read("agent-trace-linked");
    const text = traceToMarkdown(linked);
    expect(linked.sources[0]).toMatchObject({ repo: "github/docs", named: 1 });
    expect(text).toContain("| github/docs | 1 of 1 | 0 | 1 of 1 |");
    expect(text).toContain("## Agents in the linked sources");
    const unread = { ...linked, sources: linked.sources.map((s) => ({ ...s, pulls: null, named: 0, likely: 0 })) };
    expect(traceToMarkdown(unread)).toContain("| github/docs | not read | not read | 1 of 1 |");
    const source = readFileSync("backend/sil_explorer/agent_repo.py", "utf8");
    // Whatever Discovery reads through the GitHub connection is also looked at for work of agents.
    expect(source).toContain("for _, repo, _ in D.WATCH.values()");
    for (const repo of ["github/advisory-database", "cisagov/kev-data", "CVEProject/cvelistV5"]) expect(source).toContain(`"${repo}"`);
  });
  it("follows one vulnerability record from party to party", () => {
    const text = traceToMarkdown(read("agent-trace-record"));
    expect(text).toContain("Public record: NVD change history, 7 entries");
    expect(text).toContain("- Likely, 2026-10-07 18:17:14 UTC");
    expect(cveId(" cve-2025-55182 ")).toBe("CVE-2025-55182");
    for (const typed of ["CVE-2025-1", "acme/tool", "CVE-2025-55182/x"]) expect(cveId(typed), typed).toBeNull();
  });
  it("puts what agents do in a repository before the timeline, once", () => {
    const text = traceToMarkdown(read("agent-trace-inside"));
    const [inside = "", timeline = ""] = text.split("## What agents do in this repository")[1]?.split("## Timeline") ?? [];
    for (const part of ["GitHub AI Moderator works in this repository", "src/agent.py works with Claude", "Claude changed 2 files", "Can a text from outside give an order to the model in agent.py?"]) {
      expect(inside, part).toContain(part);
      expect(timeline, part).not.toContain(part);
    }
    expect(timeline).toContain("### Policy change: AGENTS.md");
    expect(traceToMarkdown(read("agent-trace"))).not.toContain("What agents do");
  });
  it("ties every question to a step", () => {
    const used = new Set(trace.steps.flatMap((step) => step.questions));
    expect(trace.questions.every((q) => used.has(q.id))).toBe(true);
  });
  it("offers exactly the pages that the engine reads", () => {
    const source = readFileSync("backend/sil_explorer/agent_docs.py", "utf8");
    const watch = source.slice(source.indexOf("WATCH = {"), source.indexOf("PUBLISHERS = {"));
    expect(PAGES.map(([id]) => id).toSorted()).toEqual([...watch.matchAll(/^ {4}"([^"]+)": \(/gm)].map((m) => m[1] ?? "").toSorted());
    const names = source.slice(source.indexOf("PUBLISHERS = {"), source.indexOf("GROUP = "));
    expect(PUBLISHERS.map(([id]) => id).toSorted()).toEqual([...names.matchAll(/"(docs-[a-z]+)":/g)].map((m) => `publisher:${m[1] ?? ""}`).toSorted());
  });
});
