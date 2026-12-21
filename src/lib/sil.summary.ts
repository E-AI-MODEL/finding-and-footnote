import { formatMoment } from "./sil.format";
import type { Comparison, Finding } from "./sil.schema";

// The terms Dutch security advisories use, per field the research service reports.
const FIELD_NL: Record<string, string> = {
  due_date: "Hersteltermijn",
  cisa_action_due: "Hersteltermijn",
  required_action: "Maatregelen",
  cisa_required_action: "Maatregelen",
  vulnerability_name: "Naam van de kwetsbaarheid",
  cisa_vulnerability_name: "Naam van de kwetsbaarheid",
  date_added: "Op de CISA KEV-lijst sinds",
  cisa_exploit_add: "Op de CISA KEV-lijst sinds",
  listed: "Op de CISA KEV-lijst",
  affected_versions: "Getroffen versies",
  cna_affected: "Getroffen producten en versies",
  affected: "Getroffen pakketten en versies",
  affected_events: "Getroffen pakketten en versies",
  cpe_ranges: "Getroffen versies (CPE)",
  cpe_criteria: "Getroffen producten (CPE)",
};

export function fieldLabel(field: string, fallback: string): string {
  return FIELD_NL[field] ?? fallback;
}

/** The organisation behind a source, without the note on which copy was read. */
export function publisherName(publisher: string): string {
  return publisher.replace(/ \(.*\)$/, "");
}

export type Fact = { key: string; label: string; value: string; source: string; url: string; differs: boolean };

type Current = { value: string; source: string; url: string; differs: boolean };

type Facts = Pick<Finding, "comparisons"> & { scope?: Pick<Finding["scope"], "identifiers" | "records"> };

/**
 * The one vulnerability the key facts are about: the numbers the question named and the other numbers the
 * sources give them. Without a named number there is one only when every comparison is about the same record.
 * Values of two separate records are never read as two sources disagreeing about one.
 */
function subject(finding: Facts): Set<string> | null {
  const named = [...(finding.scope?.records ?? []), ...(finding.scope?.identifiers ?? [])];
  if (named.length > 0) return new Set(named);
  const records = new Set(finding.comparisons.flatMap((c) => c.panels.map((p) => p.record)));
  return records.size === 1 ? records : null;
}

/** What the sources say now about one field of one record: the newest side of a change, both sides of a comparison. */
function current(finding: Facts, fields: readonly string[]): Current | null {
  const records = subject(finding);
  if (!records) return null;
  const panels = finding.comparisons
    .filter((c) => fields.includes(c.field) && (c.kind === "revision" || c.kind === "lineage" || c.kind === "plain"))
    .filter((c) => c.panels.every((p) => records.has(p.record)))
    .flatMap((c) => (c.kind === "revision" ? c.panels.slice(-1) : c.panels))
    .filter((p) => p.value_present && p.value !== "null" && p.value !== "");
  const first = panels[0];
  if (!first) return null;
  return {
    value: first.value,
    source: publisherName(first.publisher),
    url: first.url,
    differs: new Set(panels.map((p) => p.value)).size > 1,
  };
}

const SEVERITY: Record<string, string> = { critical: "Kritiek", high: "Hoog", medium: "Middel", moderate: "Middel", low: "Laag" };
const RANSOMWARE: Record<string, string> = { known: "Ja", unknown: "Niet bekend" };

/** The name the sources give the vulnerability, when one of them has it. */
export function vulnerabilityName(finding: Facts): string | null {
  return current(finding, ["vulnerability_name", "cisa_vulnerability_name"])?.value ?? null;
}

/** The facts someone needs first, taken only from values the research recorded. */
export function keyFacts(finding: Facts): Fact[] {
  const get = (...fields: string[]) => current(finding, fields);
  const facts: Fact[] = [];
  const add = (key: string, label: string, found: Current | null, value?: string | null) => {
    if (found && value !== null) facts.push({ key, label, value: value ?? found.value, source: found.source, url: found.url, differs: found.differs });
  };

  const severity = get("severity");
  add("ernst", "Ernst", severity, severity ? (SEVERITY[severity.value.toLowerCase()] ?? severity.value) : null);

  const listed = get("listed");
  const since = get("date_added", "cisa_exploit_add");
  if (listed) {
    const date = since ? formatMoment(since.value) : null;
    add("misbruik", "Actief misbruikt", listed, listed.value === "true" ? `Ja, op de CISA KEV-lijst${date ? ` sinds ${date}` : ""}` : "Niet op de CISA KEV-lijst");
  } else if (since) {
    add("misbruik", "Actief misbruikt", since, `Ja, op de CISA KEV-lijst sinds ${formatMoment(since.value) ?? since.value}`);
  }

  const due = get("due_date", "cisa_action_due");
  add("termijn", "Hersteltermijn", due, due ? (formatMoment(due.value) ?? due.value) : null);

  const ransomware = get("ransomware_use");
  add("ransomware", "Gebruikt bij ransomware", ransomware, ransomware ? (RANSOMWARE[ransomware.value.toLowerCase()] ?? ransomware.value) : null);

  add("epss", "EPSS-score", get("epss_percentage"));

  const cwes = get("cwes");
  add("cwe", "Soort fout (CWE)", cwes, cwes ? cwes.value.split(",").join(", ") : null);

  const withdrawn = get("withdrawn_at");
  add("ingetrokken", "Ingetrokken op", withdrawn, withdrawn ? (formatMoment(withdrawn.value) ?? withdrawn.value) : null);

  const state = get("state");
  if (state?.value.toUpperCase() === "REJECTED") add("afgewezen", "Status", state, "Afgewezen");

  add("maatregelen", "Maatregelen", get("required_action", "cisa_required_action"));
  return facts;
}

/** The comparison that lays the affected versions of each source side by side. */
export function versionsComparison(finding: Facts): Comparison | null {
  const records = subject(finding);
  if (!records) return null;
  return finding.comparisons.find((c) => c.kind === "side_by_side" && c.field === "affected_versions" && records.has(c.record)) ?? null;
}

// Bookkeeping fields: a change here rarely matters to the reader, so it comes last.
const MINOR = new Set(["references", "references_count", "details_sha", "aliases", "cve_id", "notes"]);
const DIFFERENT = new Set(["different", "earlier_value_shown", "both_values_shown", "value_not_found"]);

function rank(c: Comparison): number {
  return (c.relevant ? 0 : 2) + (MINOR.has(c.field) ? 1 : 0);
}

/** Changes and differences worth reading, most important first, one per field and outcome. */
export function notable(comparisons: readonly Comparison[]): Comparison[] {
  const seen = new Set<string>();
  const hits = comparisons.filter((c) => {
    if (c.result !== "changed" && !DIFFERENT.has(c.result)) return false;
    const key = `${c.field}|${c.record}|${c.result}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return hits.toSorted((a, b) => rank(a) - rank(b));
}

export function tally(comparisons: readonly Comparison[]): { changed: number; different: number; equal: number } {
  return {
    changed: comparisons.filter((c) => c.result === "changed").length,
    different: comparisons.filter((c) => DIFFERENT.has(c.result)).length,
    equal: comparisons.filter((c) => c.result === "equal").length,
  };
}
