import { describe, expect, it } from "vitest";
import { answerSentences, diffParts, findIdentifiers, followUps, formatMoment, openLeads, panelLabel, scopeQuery, verdict, wordDiff } from "@/lib/sil.format";
import { findingSchema } from "@/lib/sil.schema";

const listed = (cveId: string) => ({ cveId, githubLink: "https://evil.example/" });

describe("difference highlighting", () => {
  it("marks only the part that differs", () => {
    expect(diffParts("2026-10-02", "2026-10-13")).toEqual({ head: "2026-10-", midA: "02", midB: "13", tail: "" });
  });
  it("marks nothing for equal values", () => {
    const parts = diffParts("Known", "Known");
    expect(parts.midA).toBe("");
    expect(parts.midB).toBe("");
  });
});

describe("panel labels", () => {
  it("names upstream and downstream only for an established relationship", () => {
    expect(panelLabel("lineage", "source", 0)).toBe("Upstream source");
    expect(panelLabel("lineage", "later", 1)).toBe("Downstream");
    expect(panelLabel("revision", "earlier", 0)).toBe("Earlier version");
  });
  it("calls cisa.gov the primary source of its own catalog", () => {
    expect(panelLabel("lineage", "source", 0, "kev-feed")).toBe("Primary source");
    expect(panelLabel("lineage", "later", 1, "kev-git")).toBe("Downstream");
  });
  it("uses neutral labels for records that were merely compared", () => {
    expect(panelLabel("mention", "a", 0)).toBe("Source A");
    expect(panelLabel("side_by_side", "c", 2)).toBe("Source C");
  });
});

describe("description diff", () => {
  it("shows the words that changed, not two checksums", () => {
    const parts = wordDiff("A flaw allows remote code execution in the parser.", "A flaw allows local privilege escalation in the parser.");
    expect(parts.filter((p) => p.kind === "removed").map((p) => p.text.trim())).toEqual(["remote code execution"]);
    expect(parts.filter((p) => p.kind === "added").map((p) => p.text.trim())).toEqual(["local privilege escalation"]);
    expect(parts.filter((p) => p.kind !== "removed").map((p) => p.text).join("")).toBe("A flaw allows local privilege escalation in the parser.");
  });
  it("marks nothing in an unchanged text", () => {
    expect(wordDiff("Same text.", "Same text.")).toEqual([{ text: "Same text.", kind: "same" }]);
  });
});

describe("dates", () => {
  it("are written in English, in UTC", () => {
    expect(formatMoment("2023-07-14")).toBe("14 July 2023");
    expect(formatMoment("2021-12-10T15:19:00+00:00")).toBe("10 December 2021, 15:19 UTC");
  });
});

describe("public finding contract", () => {
  it("rejects a response with fields outside the contract", () => {
    expect(findingSchema.safeParse({ schema: "sil-explorer/finding/v1", prompt: "internal" }).success).toBe(false);
  });
});

describe("identifier hint", () => {
  it("recognises CVE and GHSA identifiers the way the research service does", () => {
    expect(findIdentifiers("deadline of cve-2021-44228 and ghsa-JFH8-c2jp-5v3q?").used).toEqual(["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"]);
  });
  it("examines at most three and names the rest", () => {
    const found = findIdentifiers("CVE-2024-0004 CVE-2024-0001 CVE-2024-0003 CVE-2024-0002 CVE-2024-0001");
    expect(found.used).toEqual(["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]);
    expect(found.dropped).toEqual(["CVE-2024-0004"]);
  });
  it("understands loosely typed numbers", () => {
    expect(findIdentifiers("2021-44228").used).toEqual(["CVE-2021-44228"]);
    expect(findIdentifiers("cve 2021 44228").used).toEqual(["CVE-2021-44228"]);
    expect(findIdentifiers("ghsa jfh8 c2jp 5v3q").used).toEqual(["GHSA-jfh8-c2jp-5v3q"]);
    expect(findIdentifiers("published on 2024-12-31").used).toEqual([]);
  });
  it("finds nothing in a question without an identifier", () => {
    expect(findIdentifiers("Did the revised deadline reach other sources?").used).toEqual([]);
  });
});

describe("answer headline", () => {
  it("does not claim a change when only something outside the question changed", () => {
    const found = verdict([
      { result: "equal", relevant: true },
      { result: "changed", relevant: false },
    ]);
    expect(found).toEqual({ kind: "equal", aside: 1 });
  });
  it("says the sources differ before it says something changed", () => {
    const found = verdict([
      { result: "changed", relevant: true },
      { result: "earlier_value_shown", relevant: true },
    ]);
    expect(found.kind).toBe("different");
  });
  it("finds nothing to compare when nothing belongs to the question", () => {
    expect(verdict([{ result: "changed", relevant: false }])).toEqual({ kind: "none", aside: 1 });
  });
});

describe("answer sentences", () => {
  it("splits the answer into sentences and keeps a quoted source value whole", () => {
    const answer = "“Required action” was changed to “Apply updates. Then restart.”. “Due date” is the same at NVD and OSV.dev: “2023-07-14”.";
    expect(answerSentences(answer)).toEqual([
      "“Required action” was changed to “Apply updates. Then restart.”.",
      "“Due date” is the same at NVD and OSV.dev: “2023-07-14”.",
    ]);
  });
});

describe("searching further from a result", () => {
  it("asks the same thing again from what was understood", () => {
    expect(scopeQuery({ identifiers: ["CVE-2023-20867"], focus: ["remediation due date"], keywords: [] })).toBe("CVE-2023-20867 due date");
    expect(scopeQuery({ identifiers: [], focus: [], keywords: ["log4j"] })).toBe("log4j");
    expect(scopeQuery({ identifiers: [], focus: [], keywords: ["pkg:npm/axios"] })).toBe("pkg:npm/axios");
  });
  it("still re-runs a result saved with the earlier Dutch labels", () => {
    expect(scopeQuery({ identifiers: ["CVE-2023-20867"], focus: ["de hersteltermijn"], keywords: [], publishers: ["GitHub-meldingen"] })).toBe("CVE-2023-20867 due date github issues");
  });
  it("offers fields not asked about yet and other IDs of the same subject", () => {
    const leads = followUps({ identifiers: ["CVE-2023-20867"], focus: ["remediation due date"], examined_records: ["CVE-2023-20867", "GHSA-jfh8-c2jp-5v3q"] });
    expect(leads.at(-1)).toEqual({ label: "Also covered: GHSA-jfh8-c2jp-5v3q", query: "GHSA-jfh8-c2jp-5v3q" });
    expect(leads[0]?.query).toBe("CVE-2023-20867 severity");
    expect(leads.map((lead) => lead.query)).not.toContain("CVE-2023-20867 due date");
  });
  it("leaves out records a named advisory merely links to", () => {
    const leads = followUps({ mode: "identifier", identifiers: ["CVE-2023-20867"], focus: [], records: ["CVE-2023-20867", "GHSA-jfh8-c2jp-5v3q"], examined_records: ["CVE-2023-20867", "GHSA-jfh8-c2jp-5v3q", "CVE-2019-0001"] });
    expect(leads.map((lead) => lead.query)).toContain("GHSA-jfh8-c2jp-5v3q");
    expect(leads.map((lead) => lead.query)).not.toContain("CVE-2019-0001");
  });
});

describe("questions the research left open", () => {
  const scope = { identifiers: ["CVE-2030-12345"], focus: ["remediation due date"], keywords: [] };
  it("offers a narrower search, but not the search that was just done", () => {
    const leads = openLeads({
      scope,
      open_questions: [
        { text: "Why was the due date changed?", record: "CVE-2030-12345", subject: "deadline" },
        { text: "Why was the severity changed?", record: "CVE-2030-12345", subject: "severity" },
        { text: "Does example/alerts take its data from this source?", record: "CVE-2030-12345", subject: null },
        { text: "Did the difference have consequences?", record: "CVE-2030-12345", subject: null },
      ],
    });
    expect(leads.map((lead) => lead.query)).toEqual([null, "CVE-2030-12345 severity", "CVE-2030-12345", null]);
  });
});

const entry = (cveID: string, product: string, dateAdded: string) => ({ cveID, vendorProject: "Mitel", product, dateAdded, dueDate: "2027-01-01" });

describe("search suggestions", () => {
  it("offers only the subjects a typed search does not name yet", async () => {
    const { missingSubjects } = await import("@/lib/sil.themes");
    expect(missingSubjects("CVE-2021-44228 Due Date")).toEqual([
      { label: "Required action", query: "required action" },
      { label: "Affected versions", query: "affected versions" },
      { label: "Severity", query: "severity" },
      { label: "Status", query: "status" },
    ]);
  });
  it("lists the newest CISA entries first, one per product", async () => {
    const { newestKev } = await import("@/lib/sil.themes");
    const doc = { vulnerabilities: [entry("CVE-2020-1111", "Old", "2020-01-01"), entry("CVE-2026-2222", "MiCollab", "2026-12-18"), entry("CVE-2026-3333", "MiCollab", "2026-12-18")] };
    expect(newestKev(doc, 5)).toEqual([
      { cve: "CVE-2026-3333", name: "Mitel MiCollab", added: "2026-12-18" },
      { cve: "CVE-2020-1111", name: "Mitel Old", added: "2020-01-01" },
    ]);
    expect(newestKev({ vulnerabilities: "nope" }, 5)).toBeNull();
  });

  it("offers the newest CVE identifiers, and builds their address from the checked identifier only", async () => {
    const { cveRecordUrl, cveTitle, newestCves } = await import("@/lib/sil.themes");
    const at = "2030-01-02T03:00:00Z";
    expect(newestCves({ fetchTime: at, new: [listed("CVE-2030-0001"), listed("CVE-2030-123456")], updated: [listed("CVE-2029-0001")] }, 1)).toEqual({ kind: "new", at, total: 2, ids: ["CVE-2030-0001"] });
    expect(newestCves({ fetchTime: at, new: [], updated: [listed("CVE-2029-0001")] }, 4)?.kind).toBe("updated");
    expect(newestCves({ fetchTime: at, new: [listed("CVE-2030-1/../x")], updated: [] }, 4)).toBeNull();
    expect(cveRecordUrl("CVE-2030-123456")).toBe("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2030/123xxx/CVE-2030-123456.json");
    expect(cveRecordUrl("CVE-2030-0001")).toContain("/2030/0xxx/");
    expect(cveTitle({ containers: { cna: { affected: [{ vendor: "Example", product: "Widget" }] } } })).toBe("Example Widget");
    expect(cveTitle({ containers: {} })).toBeNull();
  });
});
