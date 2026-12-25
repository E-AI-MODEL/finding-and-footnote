import { readFileSync } from "node:fs";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { RecordTrail } from "@/components/sil/RecordTrail";
import { agentTraceSchema } from "@/lib/sil.trace";
import { findingSchema, type Comparison, type Finding } from "@/lib/sil.schema";
import { projectTrail, resultTrail } from "@/lib/sil.trail";

const load = (name: string) => findingSchema.parse(JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8")));
const base = load("full-check");
function compared(result: Comparison["result"], kind: Comparison["kind"], ...sides: [string, string][]): Finding {
  const c = base.comparisons[0], [panel] = c?.panels ?? [];
  if (!c || !panel) throw new Error("Missing comparison");
  const made = { ...c, kind, result, field: "severity", field_label: "Severity", record: "CVE-2099-10001", relevant: true, panels: sides.map(([publisher, value]) => ({ ...panel, publisher, value, value_present: true })) };
  return { ...base, comparisons: [made], evidence: [], gold: undefined, chains: undefined, scope: { ...base.scope, identifiers: ["CVE-2099-10001"], records: ["CVE-2099-10001"] } };
}
const states = (f: Finding) => resultTrail(f)?.records.map((r) => `${r.name} ${r.value} ${r.state}`);

describe("the drawing of records on a line", () => {
  afterEach(cleanup);
  it("shows the recorded values, and marks what differs", () => {
    expect(states(compared("different", "plain", ["NVD", "critical"], ["GitHub Advisory (API)", "low"]))).toEqual(["NVD critical same", "GitHub Advisory low differs"]);
    expect(states(compared("equal", "plain", ["NVD", "low"], ["OSV.dev", "low"]))).toEqual(["NVD low same", "OSV.dev low same"]);
    expect(states(compared("changed", "revision", ["NVD (Archive)", "low"], ["NVD (Archive)", "high"]))).toEqual(["Earlier low same", "Later high differs"]);
  });
  it("puts two words for one level together", () => {
    const e = base.evidence[0];
    if (!e) throw new Error("Missing evidence");
    const said = (publisher: string, word: string) => ({ ...e, ref: `ev:${publisher}`, publisher, field: "severity", record: "CVE-2099-10001", recorded_value: word, value_full: word });
    const f = { ...compared("equal", "plain", ["NVD", "low"], ["OSV.dev", "low"]), evidence: [said("GitHub", "high"), said("Red Hat", "Important"), said("Ubuntu", "medium")] };
    expect(states(f)).toEqual(["GitHub +1 High / Important same", "Ubuntu Medium differs"]);
  });
  it("draws nothing when a value does not fit or is empty, so it never looks calm over a difference", () => {
    expect(resultTrail(compared("equal", "plain", ["NVD", "null"], ["OSV.dev", "null"]))).toBeNull();
    const long = compared("different", "plain", ["NVD", "a value that is far too long to stand there"], ["OSV.dev", "low"]);
    const equal = compared("equal", "plain", ["NVD", "low"], ["OSV.dev", "low"]).comparisons;
    expect(resultTrail({ ...long, comparisons: [...long.comparisons, ...equal] })).toBeNull();
  });
  it("draws no equal records for an open search, which has no record of its own", () => {
    const f = compared("equal", "plain", ["NVD", "low"], ["OSV.dev", "low"]);
    expect(resultTrail({ ...f, scope: { ...f.scope, mode: "inquiry", identifiers: [] } })).toBeNull();
  });
  it("never draws equal records over a gap that was found", () => {
    for (const name of ["silent", "gold"]) expect(resultTrail(load(name))?.records.some((r) => r.state !== "same") ?? true, name).toBe(true);
  });
  it("follows the chosen project by time, and says when no merge was seen", () => {
    const trace = agentTraceSchema.parse(JSON.parse(readFileSync("src/test/fixtures/agent-trace-projects.json", "utf8")));
    const records = projectTrail(trace)?.records ?? [];
    expect(records.map((r) => r.name)).toEqual(["CVE record", "Issue #51", "Kept flag", "Merged #52"]);
    expect(records[2]).toMatchObject({ value: "security: false", state: "differs" });
    const open = projectTrail({ ...trace, steps: trace.steps.filter((s) => !s.headline.includes(" merged ")) });
    expect(open?.records.at(-1)).toEqual({ name: "Merge", value: "Not seen", state: "unseen" });
    expect(projectTrail({ ...trace, projects: trace.projects.map((p) => ({ ...p, followed: false })) })).toBeNull();
  });
  it("tells the same in words for who cannot see it", () => {
    render(<RecordTrail trail={{ note: "Note.", records: [{ name: "A", value: "1", state: "same" }, { name: "B", value: "2", state: "differs" }] }} />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("A: 1; B: 2 (differs).");
  });
});
