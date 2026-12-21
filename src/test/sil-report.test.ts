import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { dossierCode, scopeQuery } from "@/lib/sil.format";
import { caseRecheck, caseText } from "@/lib/sil.history";
import { RESULT } from "@/lib/sil.labels";
import { claimOrder, copySummary, evidenceNumbers, findingToExport, findingToMarkdown, readReport, REPORT_SCHEMA } from "@/lib/sil.report";
import { findingSchema, type Comparison, type HistoryFinding, type Panel } from "@/lib/sil.schema";
import { keyFacts } from "@/lib/sil.summary";

// Findings the research engine built and validated from an invented source world (backend/tests/world.py).
function fixture(name: string) {
  const text = readFileSync(resolve("src/test/fixtures", `${name}.json`), "utf8");
  const raw: unknown = JSON.parse(text);
  return findingSchema.parse(raw);
}

const limited = fixture("bronlimiet");
const valid = fixture("overdracht-geldig");
const rejected = fixture("overdracht-afgekeurd");

function outputs(finding: ReturnType<typeof fixture>) {
  const data = findingToExport(finding);
  return { copy: copySummary(finding), markdown: findingToMarkdown(finding, RESULT), json: JSON.stringify(data), data };
}

describe("finished with a source limit", () => {
  const out = outputs(limited);

  it("says both things at once, in the copied text and in both files", () => {
    expect(limited.outcome).toBe("partial");
    expect(limited.conclusion?.outcome).toBe("same_value");
    for (const text of [out.copy, out.markdown, out.json]) {
      expect(text).toContain("dezelfde waarde voor de hersteltermijn: 1 februari 2030");
      expect(text).toContain("GitHub-meldingen (limiet bereikt)");
    }
    expect(out.copy.split("\n")[1]).toMatch(/^Let op: /);
  });

  it("keeps what was looked at apart from the answer", () => {
    expect(out.data.coverage.find((c) => c.publisher === "GitHub-meldingen")?.state).toBe("not_examined");
    expect(out.data.coverage.filter((c) => c.state === "examined").map((c) => c.publisher)).toEqual(expect.arrayContaining(["CISA KEV", "NVD"]));
    expect(out.markdown).toContain("## Wat is bekeken");
    expect(out.markdown).toContain("## Bronproblemen");
  });

  it("uses the same evidence numbers on screen, in the report and in the data", () => {
    const numbers = evidenceNumbers(limited);
    const trail = claimOrder(limited).trail[0];
    const refs = trail?.panels.map((p) => numbers.get(p.evidence_ref ?? "")) ?? [];
    expect(refs.length).toBe(2);
    for (const number of refs) {
      expect(number).toMatch(/^B\d+$/);
      expect(out.copy).toContain(`[${number}]`);
      expect(out.markdown).toContain(`bewijs ${number}`);
      expect(out.data.evidence.some((e) => e.number === number)).toBe(true);
    }
    expect(out.data.claims[0]?.values.map((v) => v.evidence)).toEqual(refs);
    expect(out.data.schema).toBe(REPORT_SCHEMA);
    expect(out.data.engine.rules).toBe("sil-explorer/finding/v2");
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
    for (const text of [after.copy, after.markdown, after.json]) expect(text).toContain("een andere waarde voor de hersteltermijn");
    expect(after.data.claims[0]?.values.every((v) => v.evidence !== null)).toBe(true);
  });

  it("drops the arrow, the hand-over sentence and the status that came with it", () => {
    expect(valid.conclusion?.relation).toBe("documented");
    expect(rejected.conclusion?.relation).toBe("observed_only");
    expect(before.copy).toContain("NVD toont KEV-gegevens van CISA");
    expect(before.copy).toContain("Vervolgpublicatie");
    expect(after.copy).not.toContain("NVD toont KEV-gegevens van CISA");
    expect(after.copy).not.toContain("Vervolgpublicatie");
    expect(after.copy).toContain("niet aangetoond");
    const claim = after.data.claims.find((c) => c.id === id);
    expect(claim?.relation).toEqual({ type: "compared", directed: false, label: "Vergeleken", documentation: null });
    expect(after.markdown.split("### 1.")[1]?.split("###")[0]).toContain("alleen vergeleken");
    expect(after.markdown.split("### 1.")[1]?.split("###")[0]).not.toContain("onderbouwing:");
    expect(rejected.links.filter((l) => l.directed).every((l) => !l.claims.includes(id))).toBe(true);
    expect(before.copy).toContain("Informatieverlies is hiermee niet aangetoond");
    expect(after.data.conclusion?.loss).toBe("not_claimed");
  });
});

describe("opening a shared report", () => {
  const text = JSON.stringify(findingToExport(limited));

  it("reads back the same finding without asking any source", () => {
    expect(readReport(text)).toEqual(limited);
    expect(readReport(readFileSync(resolve("docs/voorbeeld-verslag.json"), "utf8"))?.conclusion?.outcome).toBe("same_value");
  });

  it("refuses a file that is not a report or that links outside the sources", () => {
    expect(readReport("geen json")).toBeNull();
    expect(readReport(JSON.stringify(limited))).toBeNull();
    expect(readReport(text.replaceAll("https://nvd.nist.gov/vuln/detail/", "https://evil.example/"))).toBeNull();
    expect(readReport(text.replaceAll('"schema":"sil-explorer/finding/v2"', '"schema":"sil-explorer/finding/v2","prompt":"x"'))).toBeNull();
  });
});

function panel(record: string, publisher: string, value: string): Panel {
  return { role: "source", publisher, channel: "kev-git", record, value, value_present: true, published_at: null, effective_at: null, observed_at: null, url: "https://github.com/x", evidence_ref: null };
}

function deadline(id: string, record: string, value: string): Comparison {
  return {
    id, kind: "lineage", result: "equal", field: "due_date", field_label: "Hersteltermijn", record, relevant: true,
    relation: { type: "documented_lineage", directed: true, label: "", documentation: null, edge: "E5" },
    panels: [panel(record, "CISA KEV", value), panel(record, "NVD", value)],
    timing: null, freshness: null, notes: [], analysis: null, statement: "",
  };
}

describe("two separate records", () => {
  const comparisons = [deadline("c:1", "CVE-2030-0001", "2030-02-01"), deadline("c:2", "CVE-2030-0002", "2030-03-15")];

  it("are never one source difference", () => {
    expect(keyFacts({ comparisons })).toEqual([]);
    const one = keyFacts({ comparisons, scope: { identifiers: ["CVE-2030-0001"], records: ["CVE-2030-0001"] } });
    expect(one.map((f) => [f.label, f.value, f.differs])).toEqual([["Hersteltermijn", "1 februari 2030", false]]);
  });
});

describe("the question kept until a re-check", () => {
  it("keeps field, publications, their order and the period", () => {
    const scope = { identifiers: ["CVE-2030-12345"], keywords: [], focus: ["de hersteltermijn"], publishers: ["CISA KEV", "NVD"], directed: true, window_days: 14 };
    expect(scopeQuery(scope)).toBe("CVE-2030-12345 deadline cisa -> nvd afgelopen 14 dagen");
    expect(scopeQuery({ ...scope, publishers: ["NVD", "CISA KEV"] })).toBe("CVE-2030-12345 deadline nvd -> cisa afgelopen 14 dagen");
    expect(scopeQuery({ ...scope, directed: false, window_days: 30 })).toBe("CVE-2030-12345 deadline cisa nvd");
    expect(scopeQuery(limited.scope)).toBe("CVE-2030-12345 deadline");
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
  id: "SIL-001", kind: "case_study", kind_label: "Eén geval uitgezocht", title: "An update that did not reach an earlier alert",
  loss_type: "temporal_loss", loss_type_label: "Verschil in tijd", evidence_status: "source_observed_and_import_modeled",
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
    expect(recheck?.query).toBe("CVE-2026-86950 deadline cisa github-meldingen");
    expect(recheck?.issues).toEqual(["https://github.com/RogoLabs/VulnRadar-Demo/issues/251", "https://github.com/silent1189/VulnRadar/issues/42"]);
    expect(recheck?.skipped).toBe(1);
    expect(caseRecheck(historic({ title: "No number", sources: [] }))).toBeNull();
  });

  it("never copies a suspicion or a comparison without its qualification and source", () => {
    const guess = caseText(historic({ id: "SIL-006", category: "historical_hypothesis", evidence_status_label: "Hypothesis with historical observations" }), dossier);
    expect(guess.split("\n")[0]).toBe("SIL-006 · Vermoeden: An update that did not reach an earlier alert");
    expect(guess).toContain("Dit is een vermoeden, geen vastgestelde bevinding.");
    const trace = caseText(historic({ id: "TRACE-001", category: "comparison_without_loss_classification", pdf_page: 9 }), dossier);
    expect(trace).toContain("TRACE-001 · Alleen vergeleken");
    expect(trace).toContain("er is geen informatieverlies vastgesteld");
    for (const text of [guess, trace, caseText(historic({}), dossier)]) {
      expect(text).toContain("SIL-dossier 4.1 (2026-12-20)");
      expect(text).toContain("Niet opnieuw gecontroleerd");
      expect(text).toContain("Beperking: They do not show what an operator saw or decided.");
    }
    expect(caseText(historic({}), dossier)).toContain("SIL-001 · Eerder vastgesteld");
  });
});
