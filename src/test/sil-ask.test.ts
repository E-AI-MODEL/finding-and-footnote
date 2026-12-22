import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { ask, excerpt, passagesOf, passagesOfTrace, questionWords, suggest } from "@/lib/sil.ask";
import { findingSchema } from "@/lib/sil.schema";
import { agentTraceSchema } from "@/lib/sil.trace";

const load = (name: string): unknown => JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8"));
const finding = findingSchema.parse(load("full-check"));
const passages = passagesOf(finding, "new");
const texts = (question: string, from = passages) => ask(question, from).hits.map((h) => h.text);

describe("asking earlier results", () => {
  it("gives the passage that holds the answer, as it is, with its source", () => {
    const { hits } = ask("What is the remediation due date of CVE-2030-12345?", passages);
    expect(hits[0]?.text).toMatch(/due date/i);
    expect(hits.some((h) => h.text.includes("2030-02-01") || h.text.includes("1 February 2030"))).toBe(true);
    for (const hit of hits) expect(passages.some((p) => p.text === hit.text)).toBe(true);
    expect(texts("Why was the due date changed?").join(" ")).toContain("The source gives no reason");
  });
  it("says of a value who gave it and in which version", () => {
    const old = ask("remediation due date CVE-2030-12345", passages).hits.filter((h) => h.kind === "Source value");
    expect(old.length).toBeGreaterThan(0);
    for (const hit of old) expect(hit.from).toMatch(/, version (of \d{4}-\d\d-\d\d|date not stated)$/);
  });
  it("stays silent instead of guessing", () => {
    expect(texts("What is the home address of the CEO?")).toEqual([]);
    expect(ask("Is Outlook affected?", passages).missing).toContain("outlook");
    expect(texts("what is the")).toEqual([]);
    expect(texts("due date", [])).toEqual([]);
  });
  it("never answers about another record", () => {
    expect(texts("remediation due date CVE-2030-99999")).toEqual([]);
    expect(ask("remediation due date CVE-2030-99999", passages).missing).toEqual(["cve-2030-99999"]);
  });
  it("shows the same passage once, from the newest result", () => {
    const older = passagesOf({ ...finding, observed_at: "2029-01-01T00:00:00Z" }, "old");
    const { hits } = ask("remediation due date CVE-2030-12345", [...older, ...passages]);
    expect(hits.every((h) => h.run === "new" && h.also === 1)).toBe(true);
    expect(new Set(hits.map((h) => `${h.kind}|${h.from}|${h.text}`)).size).toBe(hits.length);
  });
  it("only suggests questions that these results answer", () => {
    const offered = suggest(passages);
    expect(offered).toContain("When is CVE-2030-12345 due?");
    expect(offered.length).toBeLessThanOrEqual(4);
    for (const question of offered) expect(ask(question, passages), question).toMatchObject({ missing: [] });
    expect(suggest([])).toEqual([]);
    expect(suggest(passages.filter((p) => !/due/i.test(`${p.about} ${p.text}`)))).not.toContain("When is CVE-2030-12345 due?");
  });
  it("reads the open trace as well", () => {
    const trace = agentTraceSchema.parse(load("agent-trace-repo"));
    expect(ask("Which version of AGENTS.md did the agent follow?", passagesOfTrace(trace)).hits[0]).toMatchObject({ kind: "Agent Trace, open question", run: null });
  });
  it("marks the words it found and says when it shows a part", () => {
    const text = `${"filler ".repeat(100)}the due date moved${" filler".repeat(100)}`;
    const { parts, cut } = excerpt(text, questionWords("due dates"));
    expect(cut).toBe(true);
    expect(parts.filter((p) => p.found).map((p) => p.text)).toEqual(["due", "date"]);
    expect(text).toContain(parts.map((p) => p.text).join(""));
    expect(excerpt("short text", []).parts.map((p) => p.text).join("")).toBe("short text");
  });
});
