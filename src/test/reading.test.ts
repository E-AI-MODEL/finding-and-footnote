import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { brief } from "@/lib/sil.brief";
import { outcomeRows } from "@/lib/sil.outcome";
import { listChange, ratings, sameBase, whatChanged, wordChange } from "@/lib/sil.reading";
import { findingToMarkdown } from "@/lib/sil.report";
import { findingSchema, type Comparison, type Finding } from "@/lib/sil.schema";
import { onlyCve, startPoints } from "@/lib/sil.start";

const load = (name: string) => findingSchema.parse(JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8")));
const base = load("full-check");
const CVE = "CVE-2099-10001";

function change(field: string, before: string, after: string): Comparison {
  const c = base.comparisons[0];
  const [panel] = c?.panels ?? [];
  if (!c || !panel) throw new Error("Missing comparison");
  return { ...c, id: `c:${field}`, kind: "revision", result: "changed", field, field_label: field, record: CVE, relevant: true, panels: [{ ...panel, value: before, value_present: true }, { ...panel, value: after, value_present: true }] };
}
function said(publisher: string, field: string, value: string, record = CVE, version_at = "2099-01-02T00:00:00Z"): Finding["evidence"][number] {
  const e = base.evidence[0];
  if (!e) throw new Error("Missing evidence");
  return { ...e, ref: `ev:${publisher}${field}${record}`.replace(/\W/g, "").slice(0, 20), publisher, field, record, version_at, recorded_value: value, value_full: value };
}
const only = (evidence: Finding["evidence"], comparisons: Comparison[] = []): Finding => ({ ...base, evidence, comparisons, gold: undefined, chains: undefined, nuggets: undefined, scope: { ...base.scope, mode: "identifier", identifiers: [CVE], records: [CVE, "GHSA-aaaa-bbbb-cccc"] } });

const item = (name: string, version: string) => ["Maker", name, null, [JSON.stringify({ version, status: "affected" })]];

describe("what changed inside a list", () => {
  it("says what came, what went and what stayed", () => {
    const c = change("cna_affected", JSON.stringify([item("Reader", "1"), item("Writer", "1"), item("Old", "1")]), JSON.stringify([item("Reader", "1"), item("Writer", "2"), item("New", "1")]));
    expect(whatChanged(c)).toBe("3 product entries now, 3 before: 1 added, 1 no longer listed, 1 with other versions or status, 1 the same. No longer listed: Maker · Old.");
  });
  it("counts an address once, whatever label stands before it", () => {
    expect(listChange(change("references", '["WEB https://a.example/1"]', '["ADVISORY https://a.example/1","WEB https://a.example/2"]'))?.text).toBe("2 links now, 1 before: 1 added, 1 the same.");
  });
  it("does not count a list that was cut off", () => {
    expect(listChange(change("references", '["WEB https://a.example/1"]', '["WEB https://a.example/1","WEB https://a.ex…'))).toBeNull();
  });
  it("puts the assessment of CISA in words", () => {
    expect(whatChanged(change("adp_ssvc", "absent", '[["CISA-ADP",[["Automatable","yes"],["Exploitation","none"]]]]'))).toBe("There was no assessment before. Now: Automatable: yes, Exploitation: none.");
  });
});

const start = (a: string, b: string) => startPoints(only([], [change("summary", a, b)])).map((p) => p.why);

describe("a few words that changed in a text", () => {
  it("recognises a spelling correction", () => {
    expect(wordChange(change("summary", "Flash Player Double Free Vulnerablity", "Flash Player Double Free Vulnerability"))?.spelling).toBe(true);
  });
  it("never calls a change of meaning one", () => {
    for (const [a, b] of [["affected", "unaffected"], ["symmetric", "asymmetric"], ["now", "not"], ["version 26.15.0", "version 26.15.1"], ["authenticated", "unauthenticated"]] as const) {
      expect(wordChange(change("summary", `The product is ${a} here`, `The product is ${b} here`))?.spelling, b).toBe(false);
    }
  });
  it("suggests a changed word only when it can turn the meaning around", () => {
    expect(start("engines nd tools here", "engines and tools here")).toEqual([]);
    expect(start("this is now fixed", "this is not fixed")).toEqual(["“now” became “not”."]);
    expect(start("fixed in 1.2.3 today", "fixed in 1.2.4 today")).toEqual(["“1.2.3” became “1.2.4”."]);
  });
  it("counts it as small in the outcome and does not suggest it", () => {
    const f = only([], [change("summary", "a buffer overflow that alllows code", "a buffer overflow that allows code")]);
    expect(outcomeRows(f)[1]?.text).toContain("looks like a spelling correction");
    expect(startPoints(f)).toEqual([]);
  });
});

describe("sources that rate one vulnerability differently", () => {
  const evidence = [said("GitHub Advisory (API)", "severity", "critical", "GHSA-aaaa-bbbb-cccc"), said("GitHub Advisory (Archive)", "severity", "critical", "GHSA-aaaa-bbbb-cccc"), said("Red Hat", "severity", "Important"), said("Ubuntu", "severity", "medium"),
    said("Red Hat", "notes", "This flaw is rated Important by us. Attack complexity is high because of heap layout, so the overall rating is Important rather than Critical. Other text.")];
  it("are named, also when two copies agree with each other", () => {
    const f = only(evidence);
    expect(ratings(f).map((r) => r.text)).toEqual(["GitHub Advisory says critical; Red Hat says important (its word for high); Ubuntu says medium."]);
    expect(brief(f).headline).toBe(`Sources rate ${CVE} differently.`);
    expect(outcomeRows(f)[2]).toMatchObject({ found: true });
    expect(brief(f).uncertain.join(" ")).toContain("is not an error");
  });
  it("come with the source's own reason, quoted", () => {
    expect(startPoints(only(evidence))[0]?.quote).toBe("Red Hat: “Attack complexity is high because of heap layout, so the overall rating is Important rather than Critical.”");
  });
  it("are not claimed for two words of one level, an older value or another vulnerability", () => {
    expect(ratings(only([said("GitHub Advisory", "severity", "high"), said("Red Hat", "severity", "Important")]))).toEqual([]);
    expect(ratings(only([said("Ubuntu", "severity", "low", CVE, "2099-01-01T00:00:00Z"), said("Ubuntu", "severity", "high"), said("Red Hat", "severity", "Important")]))).toEqual([]);
    expect(ratings(only([said("Ubuntu", "severity", "low", "CVE-2099-10002"), said("Red Hat", "severity", "Important")]))).toEqual([]);
  });
});

describe("where to start", () => {
  it("limits what it says to the values that were compared", () => {
    expect(outcomeRows(only([]))[2]?.text).toBe("No value of two sources could be compared.");
    for (const name of ["full-check", "inquiry", "source-limit"]) expect(JSON.stringify(outcomeRows(load(name)))).not.toContain("do not contradict");
  });
  it("never gives more than three, each with a reason, and leaves the result itself as it was", () => {
    for (const name of ["full-check", "handover-valid", "inquiry", "gold", "silent"]) {
      const f = load(name), before = JSON.stringify(f), points = startPoints(f);
      expect(points.length, name).toBeLessThanOrEqual(3);
      expect(points.every((p) => p.why.length > 0), name).toBe(true);
      for (const p of points) expect(findingToMarkdown(f)).toContain(p.why);
      expect(JSON.stringify(f), name).toBe(before);
    }
  });
  it("offers Agent Trace only for a search about one vulnerability", () => {
    expect(onlyCve(only([]))).toBe(CVE);
    expect(onlyCve({ ...only([]), scope: { ...only([]).scope, identifiers: [CVE, "CVE-2099-10002"] } })).toBeNull();
  });
  it("does not call added temporal parts a different score", () => {
    const c = change("cvss_v3_vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L/E:X/RL:O/RC:C");
    expect(sameBase(c)).toBe(true);
    const f = only([], [{ ...c, kind: "lineage", result: "different" }]);
    expect(outcomeRows(f)[2]?.text).toContain("the base score parts are the same");
    expect(startPoints(f)).toEqual([]);
    expect(sameBase(change("cvss_v3_vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"))).toBe(false);
  });
});
