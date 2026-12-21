import { describe, expect, it } from "vitest";
import { planGithubRequest } from "@/lib/github-proxy";

describe("planGithubRequest", () => {
  it("lets the engine's advisory lookups through unchanged", () => {
    expect(planGithubRequest("/advisories?cve_id=CVE-2023-20867&per_page=3")).toEqual({
      target: "/advisories?cve_id=CVE-2023-20867&per_page=3",
      mustBePublic: null,
    });
    expect(planGithubRequest("/advisories/GHSA-qm59-f7vh-3m2p")?.target).toBe("/advisories/GHSA-qm59-f7vh-3m2p");
    // A package search names one package; the advisory database is public by nature.
    expect(planGithubRequest("/advisories?affects=axios&ecosystem=npm&per_page=3")?.target).toBe("/advisories?affects=axios&ecosystem=npm&per_page=3");
  });

  it("allows commit history only for the fixed public repositories", () => {
    expect(planGithubRequest("/repos/cisagov/kev-data/commits?path=known_exploited_vulnerabilities.json&per_page=1")).not.toBeNull();
    expect(planGithubRequest(`/repos/cisagov/kev-data/commits/${"a".repeat(40)}?per_page=1`)).not.toBeNull();
    expect(planGithubRequest("/repos/someone/private-repo/commits")).toBeNull();
  });

  it("limits every search to public repositories", () => {
    const plan = planGithubRequest("/search/issues?q=%22CVE-2023-20867%22+is%3Aissue&per_page=2&sort=updated");
    expect(new URLSearchParams(plan?.target.split("?")[1]).get("q")).toBe('"CVE-2023-20867" is:issue is:public');
    expect(planGithubRequest("/search/issues?per_page=2")).toBeNull();
    expect(planGithubRequest("/search/code?q=secret")).toBeNull();
  });

  it("requires a public check before reading an issue in any repository", () => {
    expect(planGithubRequest("/repos/acme/tool/issues/12")).toEqual({ target: "/repos/acme/tool/issues/12", mustBePublic: "acme/tool" });
  });

  it("refuses everything else", () => {
    for (const raw of ["/user", "/user/repos", "/repos/acme/tool", "/repos/acme/tool/contents/x", "https://example.com/advisories",
      "//example.com/advisories", "/advisories/../user", "/advisories?cve_id=x&token=1", "/advisories?per_page=1&per_page=2", "advisories", ""]) {
      expect(planGithubRequest(raw), raw).toBeNull();
    }
  });
});
