import { describe, expect, it } from "vitest";
import { listValue, readable } from "@/lib/sil.readable";

const ranges = (value: string, channel: string) => readable(value, channel)?.rows.map((r) => [r.title, r.range, r.fixed]);

describe("readable version data", () => {
  it("turns the CVE Program's product list into a range and a fix", () => {
    const value =
      '[["Apache Software Foundation","Apache Log4j2",null,["{\\"changes\\":[{\\"at\\":\\"2.3.1\\",\\"status\\":\\"unaffected\\"}],\\"lessThan\\":\\"2.15.0\\",\\"status\\":\\"affected\\",\\"version\\":\\"2.0-beta9\\"}"]]]';
    expect(ranges(value, "cve-services")).toEqual([["Apache Software Foundation · Apache Log4j2", ">= 2.0-beta9, < 2.15.0", "2.3.1"]]);
  });
  it("keeps a range the CVE record writes in the version itself", () => {
    expect(ranges('[["axios","axios",null,["{\\"status\\":\\"affected\\",\\"version\\":\\"< 0.31.0\\"}"]]]', "cve-services")).toEqual([["axios · axios", "< 0.31.0", ""]]);
  });
  it("reads an OSV range whatever the order of its events", () => {
    const value = '[["Maven","org.apache.logging.log4j:log4j-core",["{\\"fixed\\":\\"2.12.2\\"}","{\\"introduced\\":\\"2.4\\"}"]]]';
    expect(ranges(value, "osv-api")).toEqual([["Maven · org.apache.logging.log4j:log4j-core", ">= 2.4, < 2.12.2", "2.12.2"]]);
    expect(ranges('[["npm","axios",["{\\"introduced\\":\\"0\\"}","{\\"fixed\\":\\"0.31.0\\"}"]]]', "osv-api")).toEqual([["npm · axios", "< 0.31.0", "0.31.0"]]);
  });
  it("names NVD products and their version range", () => {
    const value = '[["cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*","2.0.1",null,null,"2.3.1",true],["cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*",null,null,null,null,true]]';
    expect(ranges(value, "nvd-api")).toEqual([
      ["apache log4j", ">= 2.0.1, < 2.3.1", ""],
      ["apache log4j 2.0 beta9", "= 2.0", ""],
    ]);
  });
  it("does not infer a CVE fix from an exclusive upper bound", () => {
    const value = JSON.stringify([["Vendor", "Product", null, [JSON.stringify({ version: "1", lessThan: "2", status: "affected" })]]]);
    expect(ranges(value, "cve-services")).toEqual([["Vendor · Product", ">= 1, < 2", ""]]);
  });
  it("does not pair flattened OSV events into invented ranges", () => {
    const value = JSON.stringify([["npm", "test", [{ introduced: "1" }, { introduced: "3" }, { fixed: "2" }, { fixed: "4" }].map((event) => JSON.stringify(event))]]);
    expect(readable(value, "osv-api")?.rows[0]?.range).toContain("Range pairing unavailable");
    expect(readable(value, "osv-api")?.rows[0]?.fixed).toBe("");
  });
  it("keeps the final complete list item without a closing array", () => {
    expect(listValue('["a","b"…')).toEqual({ items: ["a", "b"], cut: true });
  });
  it("keeps GitHub's own range and names the fix", () => {
    expect(ranges('[["npm","axios",">= 1.0.0, < 1.15.0","1.15.0"]]', "github-api")).toEqual([["npm · axios", ">= 1.0.0, < 1.15.0", "1.15.0"]]);
  });
  it("keeps the complete rows of a value that was cut off and says it was cut", () => {
    const value = '[["Maven","a:b",["{\\"introduced\\":\\"0\\"}"]],["Maven","c:d",["{\\"intro…';
    const data = readable(value, "osv-api");
    expect(data?.cut).toBe(true);
    expect(data?.rows.map((r) => [r.title, r.range])).toEqual([["Maven · a:b", "all versions"]]);
  });
  it("leaves ordinary text alone", () => {
    expect(readable("2023-07-14", "kev-git")).toBeNull();
    expect(readable("[not data", "kev-git")).toBeNull();
  });
  it("reads a list of reference links", () => {
    expect(listValue('["ADVISORY https://nvd.nist.gov/vuln/detail/CVE-2030-1","WEB https://example.org/a"]')?.items).toEqual(["ADVISORY https://nvd.nist.gov/vuln/detail/CVE-2030-1", "WEB https://example.org/a"]);
    expect(listValue("sha256:abc")).toBeNull();
  });
});
