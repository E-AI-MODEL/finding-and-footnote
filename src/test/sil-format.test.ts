import { describe, expect, it } from "vitest";
import { answerSentences, diffParts, findIdentifiers, followUps, openLeads, panelLabel, scopeQuery, verdict } from "@/lib/sil.format";
import { findingSchema } from "@/lib/sil.schema";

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
  it("uses source and later version only for an established relationship", () => {
    expect(panelLabel("lineage", "source", 0)).toBe("Oorspronkelijke bron");
    expect(panelLabel("lineage", "later", 1)).toBe("Nieuwere versie");
  });
  it("uses neutral labels for records that were merely compared", () => {
    expect(panelLabel("mention", "a", 0)).toBe("Bron A");
    expect(panelLabel("side_by_side", "c", 2)).toBe("Bron C");
  });
});

describe("public finding contract", () => {
  it("rejects a response with fields outside the contract", () => {
    expect(findingSchema.safeParse({ schema: "sil-explorer/finding/v1", prompt: "internal" }).success).toBe(false);
  });
});

describe("identifier hint", () => {
  it("recognises CVE and GHSA identifiers the way the research service does", () => {
    expect(findIdentifiers("deadline van cve-2021-44228 en ghsa-JFH8-c2jp-5v3q?").used).toEqual(["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"]);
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
    expect(findIdentifiers("gepubliceerd op 2024-12-31").used).toEqual([]);
  });
  it("finds nothing in a question without an identifier", () => {
    expect(findIdentifiers("Kwam de aangepaste deadline ook elders terecht?").used).toEqual([]);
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
    const answer = "“Wat je moet doen” is aangepast naar “Apply updates. Then restart.”. “Deadline” is hetzelfde bij NVD en OSV.dev: “2023-07-14”.";
    expect(answerSentences(answer)).toEqual([
      "“Wat je moet doen” is aangepast naar “Apply updates. Then restart.”.",
      "“Deadline” is hetzelfde bij NVD en OSV.dev: “2023-07-14”.",
    ]);
  });
});

describe("searching further from a result", () => {
  it("asks the same thing again from what was understood", () => {
    expect(scopeQuery({ identifiers: ["CVE-2023-20867"], focus: ["de deadline"], keywords: [] })).toBe("CVE-2023-20867 deadline");
    expect(scopeQuery({ identifiers: [], focus: [], keywords: ["log4j"] })).toBe("log4j");
  });
  it("offers other numbers that were found and subjects not asked about yet", () => {
    const leads = followUps({ identifiers: ["CVE-2023-20867"], focus: ["de deadline"], examined_records: ["CVE-2023-20867", "GHSA-jfh8-c2jp-5v3q"] });
    expect(leads.at(-1)).toEqual({ label: "Ook tegengekomen: GHSA-jfh8-c2jp-5v3q", query: "GHSA-jfh8-c2jp-5v3q" });
    expect(leads[0]?.query).toBe("CVE-2023-20867 ernst");
    expect(leads.map((lead) => lead.query)).toContain("CVE-2023-20867 ernst");
    expect(leads.map((lead) => lead.query)).not.toContain("CVE-2023-20867 deadline");
  });
});

describe("questions the research left open", () => {
  const scope = { identifiers: ["CVE-2030-12345"], focus: ["de deadline"], keywords: [] };
  it("offers a narrower search, but not the search that was just done", () => {
    const leads = openLeads({
      scope,
      open_questions: [
        { text: "Waarom is de deadline aangepast?", record: "CVE-2030-12345", subject: "deadline" },
        { text: "Waarom is de ernst aangepast?", record: "CVE-2030-12345", subject: "severity" },
        { text: "Haalt example/alerts zijn gegevens bij deze bron?", record: "CVE-2030-12345", subject: null },
        { text: "Had het verschil gevolgen?", record: "CVE-2030-12345", subject: null },
      ],
    });
    expect(leads.map((lead) => lead.query)).toEqual([null, "CVE-2030-12345 ernst", "CVE-2030-12345", null]);
  });
});

const entry = (cveID: string, product: string, dateAdded: string) => ({ cveID, vendorProject: "Mitel", product, dateAdded, dueDate: "2027-01-01" });

describe("search suggestions", () => {
  it("offers only the subjects a typed search does not name yet", async () => {
    const { missingSubjects } = await import("@/lib/sil.themes");
    expect(missingSubjects("CVE-2021-44228 Deadline")).toEqual([
      { label: "Maatregelen", query: "advies" },
      { label: "Getroffen versies", query: "versies" },
      { label: "Ernst", query: "ernst" },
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
});
