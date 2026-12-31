import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { webcrypto } from "node:crypto";

import { describe, expect, it, vi } from "vitest";

import { dossierCode, scopeQuery } from "@/lib/sil.format";
import { caseRecheck, caseText } from "@/lib/sil.history";
import { sourceWarnings, statusPill } from "@/lib/sil.labels";
import { claimOrder, copySummary, evidenceNumbers, findingToExport, findingToMarkdown, readReport, readReportBundle, REPORT_SCHEMA, verifyAuditDigest } from "@/lib/sil.report";
import { findingSchema, type Comparison, type HistoryFinding, type Panel } from "@/lib/sil.schema";
import { groupComparisons, keyFacts } from "@/lib/sil.summary";

// Findings the research engine built and validated from an invented source world (backend/tests/world.py).
function fixture(name: string) {
  const text = readFileSync(resolve("src/test/fixtures", `${name}.json`), "utf8");
  const raw: unknown = JSON.parse(text);
  return findingSchema.parse(raw);
}

const limited = fixture("source-limit");
const valid = fixture("handover-valid");
const rejected = fixture("handover-rejected");
const full = fixture("full-check");

const detail = (text: string) => text.split("### Details per comparison")[1]?.split("#### 2.")[0] ?? "";

function outputs(finding: ReturnType<typeof fixture>) {
  const data = findingToExport(finding);
  return { copy: copySummary(finding), markdown: findingToMarkdown(finding), json: JSON.stringify(data), data };
}

describe("finished with a source limit", () => {
  const out = outputs(limited);

  it("says both things at once, in the copied text and in both files", () => {
    expect(limited.outcome).toBe("partial");
    expect(limited.conclusion?.outcome).toBe("same_value");
    for (const text of [out.copy, out.markdown, out.json]) {
      expect(text).toContain("the same value for the remediation due date of CVE-2030-12345: 1 February 2030");
      expect(text).toContain("GitHub issues (rate limited)");
    }
    expect(out.copy.split("\n")[1]).toMatch(/^Note: /);
  });

  it("keeps what was looked at apart from the answer", () => {
    expect(out.data.coverage.find((c) => c.publisher === "GitHub issues")?.state).toBe("not_examined");
    expect(out.data.coverage.filter((c) => c.state === "examined").map((c) => c.publisher)).toEqual(expect.arrayContaining(["CISA KEV", "NVD"]));
    expect(out.markdown).toContain("## 3. Sources checked");
    expect(out.markdown).toContain("### API call summary");
    expect(sourceWarnings(limited)).toEqual([{ source: "GitHub issues", reason: "Rate limited" }]);
    expect(statusPill(limited.outcome, false).text).toBe("Completed with warnings");
    expect(statusPill(limited.outcome, true).text).toBe("In progress");       // never both at once
  });

  it("uses the same evidence numbers on screen, in the report and in the data", () => {
    const numbers = evidenceNumbers(limited);
    const trail = claimOrder(limited).trail[0];
    const refs = trail?.panels.map((p) => numbers.get(p.evidence_ref ?? "")) ?? [];
    expect(refs.length).toBe(2);
    for (const number of refs) {
      expect(number).toMatch(/^E\d+$/);
      expect(out.copy).toContain(`[${number}]`);
      expect(out.markdown).toContain(`evidence ${number}`);
      expect(out.markdown).toContain(`| ${number} |`);
      expect(out.data.evidence.some((e) => e.number === number)).toBe(true);
    }
    expect(out.data.claims[0]?.values.map((v) => v.evidence)).toEqual(refs);
    expect(out.data.schema).toBe(REPORT_SCHEMA);
    expect(out.data.engine?.rules).toBe("sil-explorer/finding/v3");
  });

  it("holds no prompt, raw question or internal state", () => {
    for (const word of ["prompt", '"question"', "Authorization", "journal.sqlite", "/tmp/", "api_key"]) expect(out.json).not.toContain(word);
  });
});

describe("a hand-over that failed validation", () => {
  const before = outputs(valid);
  const after = outputs(rejected);
  const id = valid.conclusion?.trails[0] ?? "";

  it("keeps the comparison and its evidence everywhere", () => {
    const kept = rejected.comparisons.find((c) => c.id === id);
    expect(kept?.kind).toBe("plain");
    expect(kept?.panels.map((p) => p.value)).toEqual(valid.comparisons.find((c) => c.id === id)?.panels.map((p) => p.value));
    for (const text of [after.copy, after.markdown, after.json]) expect(text).toContain("different values for the remediation due date");
    expect(after.data.claims[0]?.values.every((v) => v.evidence !== null)).toBe(true);
  });

  it("drops the arrow, the hand-over sentence and the status that came with it", () => {
    expect(valid.conclusion?.relation).toBe("documented");
    expect(rejected.conclusion?.relation).toBe("observed_only");
    expect(before.copy).toContain("NVD shows KEV data from CISA");
    expect(before.copy).toContain("Downstream");
    expect(after.copy).not.toContain("NVD shows KEV data from CISA");
    expect(after.copy).not.toContain("Downstream");
    expect(after.copy).toContain("propagation between these sources is not proven");
    const claim = after.data.claims.find((c) => c.id === id);
    expect(claim?.relation).toEqual({ type: "compared", directed: false, label: "Compared", documentation: null });
    expect(detail(before.markdown)).toContain("Proven propagation: NVD shows KEV data from CISA");
    expect(detail(after.markdown)).toContain("Compared; propagation not proven");
    expect(detail(after.markdown)).not.toContain("documentation:");
    expect(rejected.links.filter((l) => l.directed).every((l) => !l.claims.includes(id))).toBe(true);
    expect(before.copy).toContain("Information loss is not shown by this");
    expect(after.data.conclusion?.loss).toBe("not_claimed");
  });
});

describe("the complete export", () => {
  const out = outputs(full);

  it("puts all four sections in one Markdown file, differences first", () => {
    const at = (text: string) => out.markdown.indexOf(text);
    for (const section of ["## 1. Executive summary", "### Key facts", "## 2. Comparison", "### Details per comparison", "## 3. Sources checked", "### API call summary", "## 4. Evidence"]) expect(at(section)).toBeGreaterThan(-1);
    expect(at("### Cross-source discrepancies")).toBeLessThan(at("### Version changes"));
    expect(at("### Version changes")).toBeLessThan(at("### Equal values"));
    expect(out.markdown).toContain("| ID | Source | Field | Value | Version date | Retrieved | Commit / SHA-256 | Link |");
  });

  it("leaves nothing out of the JSON bundle: every comparison, every evidence item with commit and checksum", () => {
    expect(out.data.claims.length).toBe(full.comparisons.length);
    expect(out.data.evidence.length).toBe(full.evidence.length);
    expect(out.data.evidence.every((e) => "sha256" in e && "fixed_commit" in e && "retrieved_at" in e && "locator" in e)).toBe(true);
    expect(out.data.finding).toEqual(full);
    const groups = groupComparisons(full.comparisons);
    expect(groups.discrepancies.length + groups.changes.length + groups.terminology.length + groups.equal.length + groups.other.length).toBe(full.comparisons.length);
  });

  it("preserves NGBSE review references and decisions in the reading export", () => {
    const { review } = out.data;
    expect(review?.blindspots.length).toBeGreaterThan(0);
    expect(review?.gatekeeper.length).toBeGreaterThan(0);
    expect(review?.follow_up_tasks.length).toBeGreaterThan(0);
    for (const item of review?.blindspots ?? []) {
      expect(out.markdown).toContain(`review ID: ${item.id}`);
      if (item.chain_functions.length) {
        expect(out.markdown).toContain(`Chain functions: ${item.chain_functions.join(", ")}`);
      }
    }
    for (const d of review?.gatekeeper ?? []) {
      expect(out.markdown).toContain(`Round ${d.round}: ${d.gap_type} · ${d.decision}`);
    }
    for (const task of review?.follow_up_tasks ?? []) {
      expect(out.markdown).toContain(`${task.record}: ${task.text}`);
    }
  });

  it("shows cisa.gov as the primary source and its GitHub mirror as downstream", () => {
    const feed = out.data.claims.find((c) => c.relation.label === "The GitHub mirror follows the catalog on cisa.gov");
    expect(feed?.values.map((v) => [v.role_label, v.publisher])).toEqual([["Primary source", "CISA KEV (cisa.gov)"], ["Downstream", "CISA KEV (GitHub mirror)"]]);
  });
});

describe("opening a shared report", () => {
  const text = JSON.stringify(findingToExport(limited));

  it("reads back the same finding without asking any source", () => {
    expect(readReport(text)).toEqual(limited);
    expect(readReport(readFileSync(resolve("docs/example-report.json"), "utf8"))?.conclusion?.outcome).toBe("same_value");
  });

  it("preserves the original engine, including unknown provenance", () => {
    const engine = { name: "Original", repository: "repo", commit: "abc123", rules: "old" };
    const bundle = readReportBundle(JSON.stringify(findingToExport(limited, engine)));
    expect(bundle?.engine).toEqual(engine);
    expect(findingToExport(limited, bundle?.engine).engine).toEqual(engine);
    expect(findingToMarkdown(limited, engine)).toContain("not rechecked");
    expect(findingToExport(limited, null).engine).toBeNull();
    expect(readReportBundle(JSON.stringify({ schema: REPORT_SCHEMA, finding: limited }))).toBeNull();
  });
  it("refuses a file that is not a report or that links outside the sources", () => {
    expect(readReport("not json")).toBeNull();
    expect(readReport(JSON.stringify(limited))).toBeNull();
    expect(readReport(text.replaceAll("https://nvd.nist.gov/vuln/detail/", "https://evil.example/"))).toBeNull();
    expect(readReport(text.replaceAll('"schema":"sil-explorer/finding/v3"', '"schema":"sil-explorer/finding/v3","prompt":"x"'))).toBeNull();
  });
});

function panel(record: string, publisher: string, value: string): Panel {
  return { role: "source", publisher, channel: "kev-git", record, value, value_present: true, published_at: null, effective_at: null, observed_at: null, url: "https://github.com/x", evidence_ref: null };
}

function deadline(id: string, record: string, value: string): Comparison {
  return {
    id, kind: "lineage", result: "equal", field: "due_date", field_label: "Remediation due date", record, relevant: true,
    relation: { type: "documented_lineage", directed: true, label: "", documentation: null, edge: "E5" },
    panels: [panel(record, "CISA KEV", value), panel(record, "NVD", value)],
    timing: null, freshness: null, notes: [], analysis: null, statement: "",
  };
}

describe("two separate records", () => {
  const comparisons = [deadline("c:1", "CVE-2030-0001", "2030-02-01"), deadline("c:2", "CVE-2030-0002", "2030-03-15")];

  it("are never one source difference", () => {
    expect(keyFacts({ comparisons })).toEqual([]);
    expect(keyFacts({ comparisons, scope: { identifiers: [], records: ["CVE-2030-0001", "CVE-2030-0002"] } })).toEqual([]);
    expect(keyFacts({ comparisons, scope: { identifiers: ["CVE-2030-0001", "CVE-2030-0002"], records: ["CVE-2030-0001", "CVE-2030-0002"] } })).toEqual([]);
    const one = keyFacts({ comparisons, scope: { identifiers: ["CVE-2030-0001"], records: ["CVE-2030-0001"] } });
    expect(one.map((f) => [f.label, f.value, f.differs])).toEqual([["Remediation due date", "1 February 2030", false]]);
  });
});

describe("the question kept until a re-check", () => {
  it("keeps field, publications, their order and the period", () => {
    const scope = { identifiers: ["CVE-2030-12345"], keywords: [], focus: ["remediation due date"], fields: ["deadline"], publishers: ["CISA KEV", "NVD"], directed: true, window_days: 14 };
    expect(scopeQuery(scope)).toBe("CVE-2030-12345 due date cisa -> nvd last 14 days");
    expect(scopeQuery({ ...scope, publishers: ["NVD", "CISA KEV"] })).toBe("CVE-2030-12345 due date nvd -> cisa last 14 days");
    expect(scopeQuery({ ...scope, directed: false, window_days: 30 })).toBe("CVE-2030-12345 due date cisa nvd");
    expect(scopeQuery(limited.scope)).toBe("CVE-2030-12345 due date");
  });

  it("opens a dossier code as a historical case, never as a search", () => {
    expect(dossierCode("sil 1")).toBe("SIL-001");
    expect(dossierCode("SIL‑001")).toBe("SIL-001");
    expect(dossierCode("TRACE-001")).toBe("TRACE-001");
    expect(dossierCode("SIL-999")).toBe("SIL-999");
    expect(dossierCode("CVE-2021-44228")).toBeNull();
    expect(dossierCode("sil explorer")).toBeNull();
  });
});

const historic = (over: Partial<HistoryFinding>): HistoryFinding => ({
  id: "SIL-001", kind: "case_study", kind_label: "Single case study", title: "An update that did not reach an earlier alert",
  loss_type: "temporal_loss", loss_type_label: "Temporal loss", evidence_status: "source_observed_and_import_modeled",
  evidence_status_label: "Source observed; imports modeled", category: "historical_documented",
  parties: [{ name: "CISA", role: "publisher" }, { name: "public dashboard", role: "recipient" }], handoff: "Catalogue revision → published alert",
  finding: "The public catalogue changed.", limit: "They do not show what an operator saw or decided.",
  sources: [
    { id: "S1", title: "CISA's KEV catalog changed the remediation due date of CVE-2026-86950 from 2026-10-02 to 2026-10-13", url: "https://github.com/cisagov/kev-data/commit/be330da", links: 1, recheck: null },
    { id: "S2", title: "The earlier VulnRadar issue for CVE-2026-86950 is open", url: "https://github.com/RogoLabs/VulnRadar-Demo/issues/251", links: 1, recheck: null },
    { id: "S3", title: "The second VulnRadar issue for CVE-2026-86950 is open", url: "https://github.com/silent1189/VulnRadar/issues/42", links: 1, recheck: null },
    { id: "S4", title: "Dashboard refresh", url: "https://github.com/mahakkhan16/cisa-kev-dashboard/actions/runs/1", links: 1, recheck: null },
  ],
  pdf_page: 7,
  ...over,
});
const dossier = { dossier_version: "4.1", edition_date: "2026-12-20", pdf_url: "https://github.com/E-AI-MODEL/NGBSE20.3/blob/x/dossier.pdf" };

describe("the archive", () => {
  it("re-checks SIL-001 with its field and both sides, and names what it cannot aim at", () => {
    const recheck = caseRecheck(historic({}));
    expect(recheck?.query).toBe("CVE-2026-86950 due date cisa github issues");
    expect(recheck?.issues).toEqual(["https://github.com/RogoLabs/VulnRadar-Demo/issues/251", "https://github.com/silent1189/VulnRadar/issues/42"]);
    expect(recheck?.skipped).toBe(1);
    expect(caseRecheck(historic({ title: "No number", sources: [] }))).toBeNull();
  });

  it("never copies a suspicion or a comparison without its qualification and source", () => {
    const guess = caseText(historic({ id: "SIL-006", category: "historical_hypothesis", evidence_status_label: "Hypothesis with historical observations" }), dossier);
    expect(guess.split("\n")[0]).toBe("SIL-006 · Hypothesis: An update that did not reach an earlier alert");
    expect(guess).toContain("This is a hypothesis, not an established finding.");
    const trace = caseText(historic({ id: "TRACE-001", category: "comparison_without_loss_classification", pdf_page: 9 }), dossier);
    expect(trace).toContain("TRACE-001 · Comparison only");
    expect(trace).toContain("no information loss was established");
    for (const text of [guess, trace, caseText(historic({}), dossier)]) {
      expect(text).toContain("SIL dossier 4.1 (2026-12-20)");
      expect(text).toContain("Not re-checked");
      expect(text).toContain("Limitation: They do not show what an operator saw or decided.");
    }
    expect(caseText(historic({}), dossier)).toContain("SIL-001 · Previously established");
  });
});

describe("v3 audit regression", () => {
  it.each([14, 15, 40, 41, 54])("keeps all %i validated comparisons in export", n => {
    const f = structuredClone(full);
    const original = f.comparisons;
    f.comparisons = Array.from({ length: n }, (_, i) => ({ ...original[i % original.length]!, id: "c:" + i.toString(16).padStart(12, "0") }));
    // Keep the chain linked when assigning synthetic IDs for the size regression.
    for (const chain of f.chains ?? []) {
      chain.comparison_ids = chain.comparison_ids.map((id) => f.comparisons[original.findIndex((c) => c.id === id)]!.id);
    }
    f.conclusion = f.conclusion ? { ...f.conclusion, trails: [] } : null;
    f.counts.comparisons = n;
    if (!f.integrity) throw new Error("Missing audit fixture");
    Object.assign(f.integrity, { generated: n, validated: n, retained: n, rejected: 0 });
    const data = findingToExport(f);
    expect(data.claims).toHaveLength(n);
    expect(data.evidence).toHaveLength(f.evidence.length);
    expect(data.integrity?.complete).toBe(true);
    f.counts.comparisons = n - 1;
    expect(() => findingToExport(f)).toThrow("Incomplete audit export");
  });
  it("rejects a truncated or altered report projection", () => {
    const data = findingToExport(full);
    data.claims.pop();
    expect(readReport(JSON.stringify(data))).toBeNull();
  });
});

it("recomputes the actual Python audit digest and every full-value digest", async () => {
  vi.stubGlobal("crypto", webcrypto);
  try {
    expect(await verifyAuditDigest(full)).toBe(true);
    const changed = structuredClone(full);
    changed.evidence[0]!.value_full = "tampered";
    expect(await verifyAuditDigest(changed)).toBe(false);
  } finally { vi.unstubAllGlobals(); }
});
