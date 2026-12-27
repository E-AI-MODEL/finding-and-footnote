import { describe, expect, it } from "vitest";

import { brief } from "@/lib/sil.brief";
import { goldText, isChange, otherChains } from "@/lib/sil.gold";
import { findingToExport, findingToMarkdown, readReport } from "@/lib/sil.report";
import { planGithubRequest } from "@/lib/github-proxy";
import { findingSchema } from "@/lib/sil.schema";
import raw from "./fixtures/receivers.json";

const finding = findingSchema.parse(raw);

describe("who takes a vulnerability up after the records", () => {
  it("shows the scanner step and the rules in every export", () => {
    const text = findingToMarkdown(finding);
    for (const part of ["N10 Identification and matching, Anchore, the version data for Grype", "still takes 3.0.24 for repaired", "N13 Instruction and coordination, Sigma (pull request #7)", "Exists since 4 January 2030"]) expect(text).toContain(part);
    expect(readReport(JSON.stringify(findingToExport(finding)))?.chains).toEqual(finding.chains);
  });

  it("does not count a rule or a check as a changed fact", () => {
    const rules = (finding.chains ?? []).filter((c) => c.subject === "detection");
    expect(rules).toHaveLength(1);
    expect(rules.some(isChange)).toBe(false);
    expect(otherChains({ chains: rules })).toHaveLength(1);
    expect(goldText({ chains: rules })).toContain("No changed fact could be followed");
    expect(brief({ ...finding, chains: rules, gold: undefined }).uncertain.join(" ")).not.toContain("Sigma");
  });

  it("asks GitHub only for the dates of a public check and for proposals", () => {
    const path = "/repos/projectdiscovery/nuclei-templates/commits?path=http%2Fcves%2F2026%2FCVE-2026-1234.yaml&per_page=100";
    expect(planGithubRequest(path)?.mustBePublic).toBeNull();
    expect(planGithubRequest("/repos/projectdiscovery/nuclei-templates/contents/http/cves")).toBeNull();
    expect(planGithubRequest("/search/code?q=CVE-2026-1234")).toBeNull();
    expect(planGithubRequest(`/search/issues?q=${encodeURIComponent('"CVE-2026" created:>=2026-12-20 is:pr repo:SigmaHQ/sigma repo:elastic/detection-rules repo:splunk/security_content repo:Azure/Azure-Sentinel -org:E-AI-MODEL')}&per_page=100`)?.target).toContain("is%3Apublic");
  });
});
