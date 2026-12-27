import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { FIXED_REPOS } from "@/lib/github-proxy";
import { repeatRun, scopeQuery } from "@/lib/sil.format";
import { findingSchema, type Panel } from "@/lib/sil.schema";
import { whitespaceOnly } from "@/lib/sil.summary";

// The Python layer decides and the app shows. A few small lists exist on both sides; this keeps them the same.
const read = (path: string) => readFileSync(path, "utf8");
const py = (file: string) => read(`backend/sil_explorer/${file}.py`);
const strings = (text: string) => [...text.matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? "").toSorted();
const fixture = (name: string) => findingSchema.parse(JSON.parse(read(`src/test/fixtures/${name}.json`)));
const spacing = (panels: Panel[], ...values: string[]) => panels.map((panel, i) => ({ ...panel, value: values[i] ?? "" }));
const pairs = (text: string) => [...text.matchAll(/"?(\w+)"?: "(\w+)"/g)].map((m) => `${m[1]}=${m[2]}`);

function block(source: string, start: string, end: string): string {
  const from = source.indexOf(start);
  if (from < 0) throw new Error(`Not found: ${start}`);
  return source.slice(from + start.length, source.indexOf(end, from + start.length));
}

describe("lists shared by Python and TypeScript", () => {
  it("ranks the same fields as bookkeeping", () => {
    expect(strings(block(read("src/lib/sil.summary.ts"), "const MINOR = new Set([", "]"))).toEqual(strings(block(py("conclude"), "\nMINOR = {", "}")));
  });

  it("reads the same severity words as one level", () => {
    expect(pairs(block(read("src/lib/sil.summary.ts"), "const SEVERITY_LEVEL: Record<string, string> = {", "}"))).toEqual(pairs(block(py("conclude"), "\nSEVERITY_LEVEL = {", "}")));
  });

  it("links only to the same public hosts", () => {
    expect(strings(block(read("src/lib/sil.report.ts"), "const PUBLIC_HOSTS = new Set([", "]"))).toEqual(
      strings(`${block(py("validate"), "\nPUBLIC_HOSTS = {", "}")}${block(py("external_sources"), "\nHOSTS = {", "}")}`),
    );
  });

  it("lets the engine read every agent page through the GitHub connection, and nothing beside it", () => {
    const watched = [...block(py("agent_docs"), "\nWATCH = {", "\n}").matchAll(/"docs-\w+", "([^"]+)"/g)].map((m) => m[1] ?? "");
    expect(new Set(watched).size).toBe(8);
    expect(FIXED_REPOS.toSorted()).toEqual([...new Set([...watched, "github/advisory-database", "cisagov/kev-data", "CVEProject/cvelistV5", /CHECK_REPO = "[^"]+", "([^"]+)"/.exec(py("receivers"))?.[1] ?? ""])].toSorted());
  });

  it("can repeat a check on every publication the service recognises", () => {
    const known = [...block(py("interpret"), "\nPUBLISHERS = {", "\n}").matchAll(/^ {4}"[\w-]+": \("([^"]+)"/gm)].map((m) => m[1] ?? "");
    expect(known.length).toBeGreaterThan(10);
    for (const name of known) {
      expect(scopeQuery({ identifiers: ["CVE-2030-0001"], focus: [], keywords: [], publishers: [name] }), name).not.toBe("CVE-2030-0001");
    }
  });
});

describe("repeating a check", () => {
  it("keeps an Agent Discovery run an Agent Discovery run", () => {
    const scope = { mode: "inquiry", identifiers: [], focus: [], keywords: [] };
    expect(repeatRun({ ...scope, window_days: 30 })).toEqual({ question: "", inquiryDays: 30 });
    expect(repeatRun({ ...scope, window_days: 3 })).toEqual({ question: "", inquiryDays: 3 });
    expect(repeatRun({ ...scope, mode: "topic", window_days: 7 })).toEqual({ question: "last 7 days" });
    expect(repeatRun({ ...scope, mode: "topic", window_days: 30 })).toBeNull();
  });
});

describe("spacing changes", () => {
  it("are told apart from changes in wording", () => {
    const base = fixture("full-check").comparisons.find((c) => c.kind === "revision");
    if (!base) throw new Error("Missing revision");
    expect(whitespaceOnly({ kind: "revision", panels: spacing(base.panels, "a b\n", "a  b") })).toBe(true);
    expect(whitespaceOnly({ kind: "revision", panels: spacing(base.panels, "a b", "a c") })).toBe(false);
  });
});
