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

  it("reads commits only of a repository that is public", () => {
    expect(planGithubRequest("/repos/cisagov/kev-data/commits?path=known_exploited_vulnerabilities.json&per_page=1")).not.toBeNull();
    expect(planGithubRequest(`/repos/cisagov/kev-data/commits/${"a".repeat(40)}?per_page=1`)).not.toBeNull();
    expect(planGithubRequest(`/repos/someone/private-repo/commits/${"a".repeat(40)}`)?.mustBePublic).toBe("someone/private-repo");
    // Any other repository is only read after GitHub has said that it is public.
    expect(planGithubRequest("/repos/cisagov/kev-data/commits?per_page=1")?.mustBePublic).toBe("cisagov/kev-data");
    expect(planGithubRequest("/repos/someone/private-repo/commits")?.mustBePublic).toBe("someone/private-repo");
  });

  it("confirms every repository that a visitor names before anything of it is read", () => {
    const sha = "a".repeat(40);
    for (const path of ["pulls?state=all&sort=updated&direction=desc&per_page=50", "issues?state=all&sort=updated&direction=desc&per_page=100", "pulls/7", "pulls/7/commits?per_page=100", "pulls/7/reviews?per_page=100", `commits/${sha}/check-runs?per_page=100`, "commits?path=AGENTS.md&per_page=30", "commits?since=2026-01-01&per_page=100&page=2", `commits/${sha}`,
      `git/trees/${sha}?recursive=1`, "actions/workflows/ai-moderator.yml/runs?per_page=1&created=%3E%3D2026-01-01"]) {
      expect(planGithubRequest(`/repos/acme/tool/${path}`), path).toEqual({ target: `/repos/acme/tool/${path}`, mustBePublic: "acme/tool" });
    }
    for (const path of ["git/trees/main", "git/blobs/x", "actions/runs/7/logs", "actions/artifacts", "actions/workflows/a.yml/dispatches", "actions/workflows/a.sh/runs", "actions/workflows/a.yml/runs?actor=x", "pulls/7/files", "pulls/7/comments", "actions/secrets", "collaborators", "pulls?head=x", "issues?creator=x", "issues/7/events", `commits/${sha}/status`]) expect(planGithubRequest(`/repos/acme/tool/${path}`), path).toBeNull();
  });

  it("limits every search to public repositories", () => {
    const plan = planGithubRequest("/search/issues?q=%22CVE-2023-20867%22+is%3Aissue&per_page=2&sort=updated");
    expect(new URLSearchParams(plan?.target.split("?")[1]).get("q")).toBe('"CVE-2023-20867" is:issue is:public');
    expect(planGithubRequest("/search/issues?per_page=2")).toBeNull();
    expect(planGithubRequest("/search/code?q=secret")).toBeNull();
  });

  it("requires a public check before reading an issue in any repository", () => {
    expect(planGithubRequest("/repos/acme/tool/issues/12")).toEqual({ target: "/repos/acme/tool/issues/12", mustBePublic: "acme/tool" });
    expect(planGithubRequest("/repos/acme/tool/issues/12/comments?per_page=30")).toEqual({ target: "/repos/acme/tool/issues/12/comments?per_page=30", mustBePublic: "acme/tool" });
    expect(planGithubRequest("/repos/acme/tool/issues/12/comments?since=2026-01-01")).toBeNull();
    expect(planGithubRequest("/repos/acme/tool/issues/comments/12")).toBeNull();
  });

  it("refuses everything else", () => {
    for (const raw of ["/user", "/user/repos", "/repos/acme/tool", "/repos/acme/tool/contents/x", "https://example.com/advisories",
      "//example.com/advisories", "/advisories/../user", "/advisories?cve_id=x&token=1", "/advisories?per_page=1&per_page=2", "advisories", ""]) {
      expect(planGithubRequest(raw), raw).toBeNull();
    }
  });
});
