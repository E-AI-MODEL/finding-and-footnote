import { formatMoment, formatTime } from "./sil.format";
import { listValue, readable } from "./sil.readable";
import { silImpact } from "./sil.priority";
import type { Comparison, Finding, Panel } from "./sil.schema";

// The terms security advisories use, per field the research service reports.
const FIELD_EN: Record<string, string> = {
  due_date: "Remediation due date",
  cisa_action_due: "Remediation due date",
  required_action: "Required action",
  cisa_required_action: "Required action",
  vulnerability_name: "Vulnerability name",
  cisa_vulnerability_name: "Vulnerability name",
  date_added: "Added to CISA KEV",
  cisa_exploit_add: "Added to CISA KEV",
  listed: "On CISA KEV catalog",
  ransomware_use: "Known ransomware use",
  severity: "Severity",
  cwes: "Weakness (CWE)",
  withdrawn_at: "Withdrawn at",
  epss_percentage: "EPSS score",
  references: "References",
  references_count: "Reference count",
  details_sha: "Description",
  summary: "Summary",
  aliases: "Aliases",
  cve_id: "CVE ID",
  state: "Record state",
  vuln_status: "NVD status",
  affected_versions: "Affected versions",
  cna_affected: "Affected products and versions",
  cna_default_status: "Status without a version",
  adp_ssvc: "CISA assessment (SSVC)",
  affected: "Affected packages and versions",
  affected_events: "Affected packages and versions",
  cpe_ranges: "Affected versions (CPE)",
  cpe_criteria: "Affected products (CPE)",
};

export function fieldLabel(field: string, fallback: string): string {
  return FIELD_EN[field] ?? fallback;
}

/** The organisation behind a source, without the note on which copy was read. */
export function publisherName(publisher: string): string {
  return publisher.replace(/ \(.*\)$/, "");
}

// Words two publishers use for one severity level. Mirrors SEVERITY_LEVEL in backend/sil_explorer/conclude.py.
const SEVERITY_LEVEL: Record<string, string> = { moderate: "medium" };

/** Two severity words for one level, such as medium and moderate: a difference in terminology, not in assessment. */
export function terminologyOnly(c: Pick<Comparison, "field" | "kind" | "result" | "panels">): boolean {
  if (c.field !== "severity" || (c.kind !== "lineage" && c.kind !== "plain") || c.result !== "different") return false;
  const a = c.panels[0]?.value.trim().toLowerCase() ?? "";
  const b = c.panels.at(-1)?.value.trim().toLowerCase() ?? "";
  return a !== b && (SEVERITY_LEVEL[a] ?? a) === (SEVERITY_LEVEL[b] ?? b);
}

const DISCREPANCY = new Set(["different", "earlier_value_shown", "both_values_shown", "value_not_found"]);
// Bookkeeping fields: a change here rarely matters to the reader, so it comes last. Mirrors MINOR in conclude.py.
const MINOR = new Set(["references", "references_count", "details_sha", "aliases", "cve_id", "notes", "nvd_published_at"]);

function empty(panel: Panel): boolean {
  return !panel.value_present || panel.value === "null" || panel.value === "" || panel.value === "empty";
}

export type Groups = {
  /** Two sources state different values in the versions checked. */
  discrepancies: Comparison[];
  /** One source changed its own record between two versions. */
  changes: Comparison[];
  /** Different words for the same level. */
  terminology: Comparison[];
  /** Equal values. */
  equal: Comparison[];
  other: Comparison[];
};

const flat = (value: string) => value.split(/\s+/).join(" ").trim();

/** A change in which only spaces or line breaks moved. Mirrors whitespace_only in conclude.py. */
export function whitespaceOnly(c: Pick<Comparison, "kind" | "panels">): boolean {
  const before = c.panels[0];
  const after = c.panels.at(-1);
  if (c.kind !== "revision" || !before?.value_present || !after?.value_present) return false;
  return flat(before.value) === flat(after.value);
}

/** A source took its record back: off the list of exploited vulnerabilities, withdrawn or rejected. Mirrors taken_back in conclude.py. */
export function takenBack(c: Pick<Comparison, "kind" | "field" | "panels">): boolean {
  const after = c.panels.at(-1);
  if (c.kind !== "revision" || !after?.value_present) return false;
  return (c.field === "listed" && after.value === "false") || (c.field === "withdrawn_at" && !["", "null", "absent", "empty"].includes(after.value)) || (c.field === "state" && after.value.toUpperCase() === "REJECTED");
}

const LINKS = new Set(["references", "references_count"]);

/** Whether every change is about reference links or spacing: recorded, but never the news. */
export const onlySmall = (changes: readonly Comparison[]): boolean => changes.length > 0 && changes.every((c) => LINKS.has(c.field) || whitespaceOnly(c));

function rank(c: Comparison): number {
  // An entry that joined or left the CISA KEV catalog is the most consequential change there is.
  if (c.kind === "revision" && (c.field === "listed" || takenBack(c))) return -1;
  return (c.relevant ? 0 : 4) + (whitespaceOnly(c) ? 2 : MINOR.has(c.field) ? 1 : 0);
}

const byRank = (list: Comparison[]) => list.toSorted((a, b) => rank(a) - rank(b) || silImpact(b) - silImpact(a));

/** Every comparison including the non-comparable version tables, sorted into what kind of difference it is. Nothing is dropped. */
export function groupComparisons(comparisons: readonly Comparison[]): Groups {
  const groups: Groups = { discrepancies: [], changes: [], terminology: [], equal: [], other: [] };
  for (const c of comparisons) {
    if (c.kind === "side_by_side") { groups.other.push(c); continue; }
    if (terminologyOnly(c)) groups.terminology.push(c);
    else if (c.kind === "revision") groups.changes.push(c);
    else if (DISCREPANCY.has(c.result)) groups.discrepancies.push(c);
    else if (c.result === "equal") groups.equal.push(c);
    else groups.other.push(c);
  }
  return { discrepancies: byRank(groups.discrepancies), changes: byRank(groups.changes), terminology: groups.terminology, equal: byRank(groups.equal), other: byRank(groups.other) };
}

/** Whether a comparison has no value on any side, such as "withdrawn" on an active advisory. */
export function allEmpty(c: Comparison): boolean {
  return c.panels.every(empty);
}

export function tally(comparisons: readonly Comparison[]): { changed: number; different: number; equal: number; terminology: number } {
  const g = groupComparisons(comparisons);
  return { changed: g.changes.length, different: g.discrepancies.length, equal: g.equal.length, terminology: g.terminology.length };
}

/** Changes and differences worth reading, most important first, one per field and outcome. */
export function notable(comparisons: readonly Comparison[]): Comparison[] {
  const g = groupComparisons(comparisons);
  const seen = new Set<string>();
  return [...g.discrepancies, ...g.changes]
    .filter((c) => {
      const key = `${c.field}|${c.record}|${c.result}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .toSorted((a, b) => rank(a) - rank(b) || silImpact(b) - silImpact(a));
}

export type Fact = { key: string; label: string; value: string; source: string; url: string; differs: boolean; badge?: boolean };

type Current = { value: string; source: string; url: string; differs: boolean };

type Facts = Pick<Finding, "comparisons"> & { scope?: Pick<Finding["scope"], "identifiers" | "records"> };

/**
 * The one vulnerability the key facts are about: the IDs the query named and the aliases the sources give them.
 * Without a named ID there is one only when every comparison is about the same record.
 * Values of two separate records are never read as two sources disagreeing about one.
 */
function subject(finding: Facts): Set<string> | null {
  const named = [...(finding.scope?.records ?? []), ...(finding.scope?.identifiers ?? [])];
  // Multiple explicitly requested IDs may be unrelated. No single-record facts
  // or publication timeline can safely summarize them together.
  if ((finding.scope?.identifiers.length ?? 0) > 1 || new Set(named.filter((id) => id.startsWith("CVE-"))).size > 1) return null;
  if (named.length > 0) return new Set(named);
  const records = new Set(finding.comparisons.flatMap((c) => c.panels.map((p) => p.record)));
  return records.size === 1 ? records : null;
}

const panelKey = (p: Panel) => `${p.record}|${p.publisher}|${p.channel}`;
const panelTime = (p: Panel) => {
    const value = Date.parse(p.effective_at ?? p.observed_at ?? "");
    return Number.isNaN(value) ? -Infinity : value;
};

function panelsOf(finding: Facts, fields: readonly string[], keepEmpty = false): Panel[] {
  const records = subject(finding);
  if (!records) return [];
  const panels = finding.comparisons
    .filter((c) => fields.includes(c.field) && (c.kind === "revision" || c.kind === "lineage" || c.kind === "plain"))
    .filter((c) => c.panels.every((p) => records.has(p.record)))
    .flatMap((c) => (c.kind === "revision" ? c.panels.slice(-1) : c.panels));
  // Each publication can occur in several historical comparisons. Keep only
  // its latest dated observations, including an explicit missing value.
  const latest = new Map<string, number>();
  for (const p of panels) {
    const t = panelTime(p);
    latest.set(panelKey(p), Math.max(latest.get(panelKey(p)) ?? -Infinity, t));
  }
  return panels.filter((p) => panelTime(p) === (latest.get(panelKey(p)) ?? -Infinity))
    .filter((p) => keepEmpty || !empty(p));
}

/** What the sources say now about one field of one record: the newest side of a change, both sides of a comparison. */
function current(finding: Facts, fields: readonly string[]): Current | null {
  const panels = panelsOf(finding, fields);
  // The publisher's own site leads when it is among the sources.
  const first = panels.find((p) => p.channel === "kev-feed") ?? panels[0];
  if (!first) return null;
  const norm = (value: string) => (fields.includes("severity") ? (SEVERITY_LEVEL[value.toLowerCase()] ?? value.toLowerCase()) : value);
  return { value: first.value, source: first.publisher, url: first.url, differs: new Set(panels.map((p) => norm(p.value))).size > 1 };
}

const SEVERITY: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", moderate: "Medium (moderate)", low: "Low" };
const RANSOMWARE: Record<string, string> = { known: "Known", unknown: "Unknown" };

/** The name the sources give the vulnerability, when one of them has it. */
export function vulnerabilityName(finding: Facts): string | null {
  return current(finding, ["vulnerability_name", "cisa_vulnerability_name"])?.value ?? null;
}

/** The facts someone needs first, taken only from values the research recorded. */
export function keyFacts(finding: Facts): Fact[] {
  const get = (...fields: string[]) => current(finding, fields);
  const facts: Fact[] = [];
  const add = (key: string, label: string, found: Current | null, value?: string | null, badge = false) => {
    if (found && value !== null) facts.push({ key, label, value: value ?? found.value, source: found.source, url: found.url, differs: found.differs, ...(badge ? { badge } : {}) });
  };

  const severity = get("severity");
  add("severity", "Severity", severity, severity ? (SEVERITY[severity.value.toLowerCase()] ?? severity.value) : null);

  const listed = get("listed");
  const since = get("date_added", "cisa_exploit_add");
  if (listed) {
    const date = since ? formatMoment(since.value) : null;
    add("exploited", "Actively exploited", listed, listed.value === "true" ? `Yes, on CISA KEV${date ? ` since ${date}` : ""}` : "Not on CISA KEV");
  } else if (since) {
    add("exploited", "Actively exploited", since, `Yes, on CISA KEV since ${formatMoment(since.value) ?? since.value}`);
  }

  const due = get("due_date", "cisa_action_due");
  add("due", "Remediation due date", due, due ? (formatMoment(due.value) ?? due.value) : null);

  const ransomware = get("ransomware_use");
  add("ransomware", "Known ransomware use", ransomware, ransomware ? (RANSOMWARE[ransomware.value.toLowerCase()] ?? ransomware.value) : null);

  add("epss", "EPSS score", get("epss_percentage"));

  const cwes = get("cwes");
  add("cwe", "Weakness (CWE)", cwes, cwes ? cwes.value.split(",").join(", ") : null);

  // Withdrawn or rejected is a fact; an advisory no source has withdrawn is simply active.
  const withdrawn = get("withdrawn_at");
  const state = get("state");
  const asked = panelsOf(finding, ["withdrawn_at"], true)[0];
  if (withdrawn) add("status", "Status", withdrawn, `Withdrawn ${formatMoment(withdrawn.value) ?? withdrawn.value}`, true);
  else if (state?.value.toUpperCase() === "REJECTED") add("status", "Status", state, "Rejected", true);
  else if (asked) facts.push({ key: "status", label: "Status", value: "Active", source: asked.publisher, url: asked.url, differs: false, badge: true });

  add("action", "Required action", get("required_action", "cisa_required_action"));
  return facts;
}

/** The comparison that lays the affected versions of each source side by side. */
export function versionsComparisons(finding: Facts): Comparison[] {
  return finding.comparisons.filter((c) => c.kind === "side_by_side" && c.field === "affected_versions");
}

export function versionsComparison(finding: Facts): Comparison | null {
  const records = subject(finding);
  const all = versionsComparisons(finding);
  return (records ? all.find((c) => records.has(c.record)) : undefined) ?? all[0] ?? null;
}

export type VersionRow = { source: string; product: string; range: string; fixed: string; date: string | null; url: string; cut: boolean };

/** Affected versions as table rows: one line per source and product, in ranges a person can read. */
export function versionRows(c: Comparison): VersionRow[] {
  return c.panels.flatMap((panel) => {
    const data = panel.value_present ? readable(panel.value, panel.channel) : null;
    const date = formatMoment(panel.effective_at)?.split(",")[0] ?? null;
    if (!data) return [{ source: panel.publisher, product: "", range: panel.value.length > 160 ? `${panel.value.slice(0, 160)}…` : panel.value, fixed: "", date, url: panel.url, cut: false }];
    return data.rows.map((row) => ({ source: panel.publisher, product: row.title, range: row.range || "Range not stated", fixed: row.fixed, date, url: panel.url, cut: data.cut }));
  });
}

export type TimelineEntry = { label: string; at: string; shown: string; url: string };

/**
 * When each source first published the subject, in order of time. This is a publication timeline taken from the
 * sources' own timestamps. It says nothing about which source took the record from which.
 */
export function timeline(finding: Facts): TimelineEntry[] {
  const records = subject(finding);
  if (!records) return [];
  const first = new Map<string, { at: string; url: string }>();
  for (const c of finding.comparisons) {
    for (const p of c.panels) {
      if (!records.has(p.record) || !p.published_at || p.channel === "github-issue") continue;
      const name = publisherName(p.publisher);
      const known = first.get(name);
      if (!known || p.published_at < known.at) first.set(name, { at: p.published_at, url: p.url });
    }
  }
  const added = current(finding, ["date_added", "cisa_exploit_add"]);
  if (added && /^\d{4}-\d{2}-\d{2}$/.test(added.value)) first.set("CISA KEV added", { at: added.value, url: added.url });
  const entries = [...first.entries()].map(([label, value]) => ({ label, ...value })).toSorted((a, b) => new Date(a.at).getTime() - new Date(b.at).getTime());
  const days = new Set(entries.map((e) => e.at.slice(0, 10)));
  return entries.map((e) => {
    const time = formatTime(e.at);
    const date = formatMoment(e.at.slice(0, 10)) ?? e.at.slice(0, 10);
    return { ...e, shown: days.size === 1 && time ? `${time} UTC` : time ? `${date}, ${time} UTC` : date };
  });
}

/** Reference links of one side of a comparison, without the type word the source puts in front. */
export function referenceLinks(value: string): { items: string[]; cut: boolean } | null {
  const list = listValue(value);
  if (!list) return null;
  return { items: list.items.map((item) => item.replace(/^[A-Z_]+ (?=https?:\/\/)/, "")), cut: list.cut };
}

/** Which reference links a later version added and which it removed. */
export function referenceChanges(before: string, after: string): { added: string[]; removed: string[] } | null {
  const a = referenceLinks(before);
  const b = referenceLinks(after);
  if (!a || !b || a.cut || b.cut) return null;
  return { added: b.items.filter((item) => !a.items.includes(item)), removed: a.items.filter((item) => !b.items.includes(item)) };
}

/** Whether a value is still the digest of a text: the text itself could not be read back from the capture. */
export function isDigest(value: string): boolean {
  return /^(sha256:)?[0-9a-f]{64}$/.test(value);
}
