import { describe, expect, it } from "vitest";
import { readable } from "@/lib/sil.readable";

describe("readable version data", () => {
  it("turns the CVE Program's product list into plain lines", () => {
    const value =
      '[["Apache Software Foundation","Apache Log4j2",null,["{\\"changes\\":[{\\"at\\":\\"2.3.1\\",\\"status\\":\\"unaffected\\"}],\\"lessThan\\":\\"2.15.0\\",\\"status\\":\\"affected\\",\\"version\\":\\"2.0-beta9\\"}"]]]';
    expect(readable(value, "cve-services")).toEqual({
      rows: [
        {
          title: "Apache Software Foundation · Apache Log4j2",
          lines: ["versie 2.0-beta9, lager dan 2.15.0, kwetsbaar, daarna vanaf 2.3.1, niet kwetsbaar"],
        },
      ],
      cut: false,
    });
  });
  it("puts the start of an OSV range before its end", () => {
    const value = '[["Maven","org.apache.logging.log4j:log4j-core",["{\\"fixed\\":\\"2.12.2\\"}","{\\"introduced\\":\\"2.4\\"}"]]]';
    expect(readable(value, "osv-api")?.rows).toEqual([
      { title: "Maven · org.apache.logging.log4j:log4j-core", lines: ["vanaf 2.4", "opgelost in 2.12.2"] },
    ]);
  });
  it("names NVD products and their version range", () => {
    const value = '[["cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*","2.0.1",null,null,"2.3.1",true],["cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*",null,null,null,null,true]]';
    expect(readable(value, "nvd-api")?.rows).toEqual([
      { title: "apache log4j", lines: ["vanaf 2.0.1, lager dan 2.3.1"] },
      { title: "apache log4j 2.0 beta9", lines: [] },
    ]);
  });
  it("names GitHub's vulnerable range and fix", () => {
    expect(readable('[["maven","org.apache.logging.log4j:log4j-core","< 2.3.1","2.3.1"]]', "github-api")?.rows).toEqual([
      { title: "maven · org.apache.logging.log4j:log4j-core", lines: ["kwetsbaar: < 2.3.1", "opgelost in 2.3.1"] },
    ]);
  });
  it("keeps the complete rows of a value that was cut off and says it was cut", () => {
    const value = '[["Maven","a:b",["{\\"introduced\\":\\"0\\"}"]],["Maven","c:d",["{\\"intro…';
    expect(readable(value, "osv-api")).toEqual({ rows: [{ title: "Maven · a:b", lines: ["vanaf 0"] }], cut: true });
  });
  it("leaves ordinary text alone", () => {
    expect(readable("2023-07-14", "kev-git")).toBeNull();
    expect(readable("[not data", "kev-git")).toBeNull();
  });
});
