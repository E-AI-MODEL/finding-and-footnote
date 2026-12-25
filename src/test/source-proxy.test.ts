import { describe, expect, it } from "vitest";
import { planSourceRequest, metadataLimit } from "@/lib/source-proxy";

const guide = (filter: string, top = "50") => planSourceRequest("api.msrc.microsoft.com", "/sug/v2.0/en-US/vulnerability", new URLSearchParams({ $filter: filter, $top: top }).toString());

describe("fixed publisher routes", () => {
  it("allows explicit paths and bounded EUVD search only", () => {
    expect(planSourceRequest("euvdservices.enisa.europa.eu", "/api/search", "text=CVE-2026-12345&page=0&size=10")).not.toBeNull();
    expect(planSourceRequest("api.msrc.microsoft.com", "/sug/v2.0/en-US/vulnerability/CVE-2026-12345", "")).not.toBeNull();
    expect(planSourceRequest("vulnerability.circl.lu", "/api/kev/", "date_from=2026-12-22&per_page=100")).not.toBeNull();
    expect(planSourceRequest("vulnerability.circl.lu", "/api/sighting/", "vuln_id=CVE-2026-159194&per_page=1&page=100000")).not.toBeNull();
    // A question that would bring posts of people along is refused.
    expect(planSourceRequest("vulnerability.circl.lu", "/api/sighting/", "vuln_id=CVE-2026-159194&per_page=100&page=1")).toBeNull();
    expect(guide("exploited eq 'Yes' and releaseDate gt 2026-12-22T00:00:00Z")).toContain("https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability?%24filter=exploited");
    expect(guide("exploited eq 'Yes' and releaseDate gt 2026-12-22T00:00:00Z", "5000")).toBeNull();
    expect(guide("exploited eq 'No'")).toBeNull();
    expect(planSourceRequest("ubuntu.com", "/security/cves/CVE-2026-12345.json", "")).not.toBeNull();
    expect(planSourceRequest("ftp.suse.com", "/pub/projects/security/csaf-vex/2026/cve-2026-12345.json", "")).not.toBeNull();
    expect(planSourceRequest("www.cisa.gov", "/sites/default/files/feeds/known_exploited_vulnerabilities.json", "")).not.toBeNull();
    for (const [host, path, query] of [
      ["127.0.0.1", "/", ""], ["ubuntu.com", "/security/cves/../../x", ""],
      ["euvdservices.enisa.europa.eu", "/api/search", "text=CVE-2026-12345&page=0&size=999"],
      ["euvdservices.enisa.europa.eu", "/api/search", "text=CVE-2026-12345&page=0&size=10&url=https://evil.example"],
      ["raw.githubusercontent.com", "/arbitrary/repo/master/file", ""],
      ["access.redhat.com", "/hydra/rest/securitydata/cve/CVE-2026-12345.json", "redirect=http://evil.example"],
    ] as const) expect(planSourceRequest(host, path, query)).toBeNull();
  });
  it("keeps the larger capture bound specific to the two metadata indexes", () => {
    expect(metadataLimit("raw.githubusercontent.com", "/rapid7/metasploit-framework/master/db/modules_metadata_base.json")).toBe(16 * 1024 * 1024);
    expect(metadataLimit("raw.githubusercontent.com", "/other/file")).toBe(6 * 1024 * 1024);
  });
});
