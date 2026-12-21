import { describe, expect, it } from "vitest";
import { diffParts, findIdentifiers, panelLabel } from "@/lib/sil.format";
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
