// One checked finding, three ways to use it: the text to copy, the report to read without the app and
// the data for a developer. All three are built here from the same finding and carry the same evidence numbers.
import { z } from "zod";

import { manifest } from "./engine/manifest";
import { formatMoment, panelLabel } from "./sil.format";
import { findingSchema, type Comparison, type Conclusion, type Coverage, type Finding } from "./sil.schema";

export const REPORT_SCHEMA = "sil-explorer/report/v1";

export const ANSWER_NL: Record<Conclusion["outcome"], string> = {
  same_value: "Dezelfde waarde",
  other_value: "Andere waarde",
  changed: "Aangepast",
  value_not_found: "Waarde niet aangetroffen in de bekeken versie",
  not_established: "Niet vastgesteld",
};

export const RELATION_NL: Record<Conclusion["relation"], string> = {
  documented: "Gedocumenteerde bronrelatie",
  documented_reverse: "Gedocumenteerd in de omgekeerde richting",
  same_record: "Twee versies van dezelfde melding",
  observed_only: "Vergeleken, overdracht niet bewezen",
  not_established: "Niet vastgesteld",
};

export const COVERAGE_NL: Record<Coverage["state"], { text: string; sign: string }> = {
  examined: { text: "Bekeken", sign: "✓" },
  partly: { text: "Deels bekeken", sign: "±" },
  not_examined: { text: "Niet bekeken", sign: "✕" },
  not_found: { text: "Niets gevonden", sign: "–" },
};

type ScopeLike = { identifiers: readonly string[]; keywords: readonly string[]; focus: readonly string[]; publishers: readonly string[]; directed: boolean; window_days: number | null };

/** The question as it was understood, in a few words: what, which field, which publications, which period. */
export function scopeParts(scope: ScopeLike): string[] {
  const subject = scope.identifiers.length > 0 ? scope.identifiers.join(", ") : scope.keywords.length > 0 ? scope.keywords.join(", ") : "Recente wijzigingen";
  return [
    subject,
    scope.focus.join(", "),
    scope.publishers.join(scope.directed ? " → " : " en "),
    scope.window_days !== null && scope.window_days !== 30 ? `afgelopen ${scope.window_days} dagen` : "",
  ].filter((part) => part !== "");
}

/** The fixed number of each piece of evidence in a finding: B1, B2, ... in the order the finding holds them. */
export function evidenceNumbers(finding: Pick<Finding, "evidence">): Map<string, string> {
  return new Map(finding.evidence.map((e, i) => [e.ref, `B${i + 1}`]));
}

/** The comparisons in reading order: the ones that carry the answer, the rest of the question, then what lies outside it. */
export function claimOrder(finding: Pick<Finding, "comparisons" | "conclusion">): { trail: Comparison[]; asked: Comparison[]; aside: Comparison[] } {
  const ids = finding.conclusion?.trails ?? [];
  const trail = ids.flatMap((id) => finding.comparisons.filter((c) => c.id === id));
  const rest = finding.comparisons.filter((c) => !ids.includes(c.id));
  return { trail, asked: rest.filter((c) => c.relevant), aside: rest.filter((c) => !c.relevant) };
}

function coverageLine(coverage: readonly Coverage[]): string {
  return coverage.map((c) => `${c.publisher}: ${c.detail.charAt(0).toLowerCase()}${c.detail.slice(1)}`).join("; ");
}

/** The text behind "Kopieer": the conclusion never travels without its limitation and its sources. */
export function copySummary(finding: Finding): string {
  const c = finding.conclusion;
  if (!c) return finding.answer;
  const numbers = evidenceNumbers(finding);
  const lines = [c.sentence];
  if (c.limit) lines.push(`Let op: ${c.limit}`);
  for (const claim of claimOrder(finding).trail.slice(0, 1)) {
    claim.panels.forEach((panel, i) => {
      const moment = formatMoment(panel.effective_at);
      const number = panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined;
      lines.push(`- ${panelLabel(claim.kind, panel.role, i)}, ${panel.publisher}: ${panel.value}${moment ? ` (versie van ${moment})` : ""}${number ? ` [${number}]` : ""} ${panel.url}`);
    });
    lines.push(`Relatie: ${c.relation_text}${c.relation_url ? ` ${c.relation_url}` : ""}`);
  }
  if (finding.coverage.length > 0) lines.push(`Bekeken: ${coverageLine(finding.coverage)}.`);
  lines.push(`${finding.final ? "Nagekeken" : "Tussenstand"} op ${formatMoment(finding.observed_at) ?? finding.observed_at} met SIL Explorer.`);
  return lines.join("\n");
}

function claimLines(c: Comparison, n: number, numbers: Map<string, string>, results: Record<string, { text: string }>): string[] {
  const lines = ["", `### ${n}. ${c.statement || `${c.field_label} (${c.record})`}`, ""];
  lines.push(`- Uitkomst: ${results[c.result]?.text ?? c.result} · ${c.field_label} · ${c.record}`);
  lines.push(
    c.relation.directed
      ? `- Relatie: ${c.relation.label}${c.relation.documentation ? ` (onderbouwing: ${c.relation.documentation})` : ""}`
      : "- Relatie: alleen vergeleken; dat de ene partij de gegevens van de andere overneemt, is niet aangetoond",
  );
  c.panels.forEach((panel, i) => {
    const dates = [
      ["gepubliceerd", formatMoment(panel.published_at)],
      ["versie van", formatMoment(panel.effective_at)],
      ["opgehaald", formatMoment(panel.observed_at)],
    ].flatMap(([name, value]) => (value ? [`${name} ${value}`] : []));
    const number = panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined;
    lines.push(`- ${panelLabel(c.kind, panel.role, i)}, ${panel.publisher}: ${panel.value}`);
    lines.push(`  ${[...dates, number ? `bewijs ${number}` : "geen bewijsstuk: de waarde is niet aangetroffen"].join(" · ")}`);
    lines.push(`  ${panel.url}`);
  });
  for (const note of [c.timing, ...c.notes]) if (note) lines.push(`- Toelichting: ${note}`);
  return lines;
}

/** The checked finding as a report that can be read and checked without the app. Adds nothing that is not in the finding. */
export function findingToMarkdown(finding: Finding, results: Record<string, { text: string }>): string {
  const c = finding.conclusion;
  const numbers = evidenceNumbers(finding);
  const scope = finding.scope;
  const order = claimOrder(finding);
  const lines = [
    "# SIL Explorer: verslag",
    "",
    `${finding.final ? "Nagekeken in de bronnen" : "Tussenstand van een lopende controle"} op ${formatMoment(finding.observed_at) ?? finding.observed_at}.`,
    "",
    "## Vraag en bereik",
    "",
    `- Gezocht op: ${scope.identifiers.length > 0 ? scope.identifiers.join(", ") : scope.keywords.length > 0 ? scope.keywords.join(", ") : "recente wijzigingen, zonder nummer of zoekwoord"}`,
    `- Gevraagd gegeven: ${scope.focus.length > 0 ? scope.focus.join(", ") : "niet beperkt tot één gegeven"}`,
    `- Bronnen in de vraag: ${scope.publishers.length > 0 ? scope.publishers.join(scope.directed ? " → " : ", ") : "niet genoemd"}`,
    `- Tijdvak: wijzigingen van de afgelopen ${scope.window_days} dagen`,
    scope.examined_records.length > 0 ? `- Bekeken meldingen: ${scope.examined_records.join(", ")}` : "",
    "",
    "## Antwoord",
    "",
    c ? c.sentence : finding.answer,
  ];
  if (c) {
    lines.push("", c.limit ? `Beperking: ${c.limit}` : "Beperking: geen andere dan het bekeken bereik.");
    lines.push("", `- Uitkomst voor het gevraagde gegeven: ${ANSWER_NL[c.outcome]}`);
    lines.push(`- Bewijs van de relatie: ${RELATION_NL[c.relation]}. ${c.relation_text}${c.relation_url ? ` Onderbouwing: ${c.relation_url}` : ""}`);
    lines.push(`- Bereik: ${c.reach}`);
  }
  lines.push("", "## Wat is bekeken", "");
  if (finding.coverage.length === 0) lines.push("- Niet per bron vastgelegd.");
  for (const entry of finding.coverage) lines.push(`- ${entry.publisher}: ${COVERAGE_NL[entry.state].text.toLowerCase()}. ${entry.detail}.`);
  lines.push("", "## Bewijs per bewering");
  let n = 0;
  for (const claim of [...order.trail, ...order.asked]) lines.push(...claimLines(claim, (n += 1), numbers, results));
  if (order.trail.length + order.asked.length === 0) lines.push("", "Geen bewering binnen de vraag.");
  if (order.aside.length > 0) {
    lines.push("", "## Buiten je vraag");
    for (const claim of order.aside) lines.push(...claimLines(claim, (n += 1), numbers, results));
  }
  lines.push("", "## Bewijsstukken", "");
  if (finding.evidence.length === 0) lines.push("Geen.");
  for (const e of finding.evidence) {
    lines.push(`- ${numbers.get(e.ref) ?? e.ref}. ${e.publisher}, ${e.record}, ${e.field_label}: ${e.recorded_value}`);
    lines.push(`  Bron: ${e.source_url}`);
    lines.push(`  ${e.commit ? `Vaste bronversie: ${e.commit}` : "Geen vaste bronversie beschikbaar: de bron kan sindsdien zijn gewijzigd."}`);
    const moments = [e.version_at ? `versie van ${formatMoment(e.version_at) ?? e.version_at}` : null, e.retrieved_at ? `opgehaald ${formatMoment(e.retrieved_at) ?? e.retrieved_at}` : null].filter(Boolean);
    if (moments.length > 0) lines.push(`  ${moments.join(" · ")}`);
    if (e.fragment) lines.push(`  Fragment: “…${e.fragment}…”`);
    if (e.sha256) lines.push(`  Controlegetal (SHA-256, aanvullend): ${e.sha256}`);
  }
  lines.push("", "## Niet vastgesteld", "");
  if (finding.not_established.length === 0) lines.push("Geen aanvullende punten.");
  for (const item of finding.not_established) lines.push(`- ${item}`);
  lines.push("", "## Bronproblemen", "");
  const problems = finding.sources.filter((s) => s.problems.length > 0);
  if (problems.length === 0) lines.push("Geen: elke opgevraagde bron gaf antwoord.");
  for (const s of problems) lines.push(`- ${s.publisher} (${s.host}): ${s.problems.map((p) => `${p.count} keer ${p.status}`).join(", ")}; ${s.retrieved} keer wel opgehaald`);
  lines.push("", "---", "", "Dit verslag staat op zichzelf. Een link naar een resultaat in SIL Explorer werkt alleen in de browser waarin de controle is gedaan.");
  return `${lines.filter((line, i) => !(line === "" && lines[i - 1] === "")).join("\n")}\n`;
}

/** The same finding for a developer: stable keys, the same evidence numbers, and the checked finding itself. */
export function findingToExport(finding: Finding) {
  const numbers = evidenceNumbers(finding);
  const order = claimOrder(finding);
  const claims = [...order.trail, ...order.asked, ...order.aside].map((c, i) => ({
    number: i + 1,
    id: c.id,
    in_question: c.relevant,
    carries_answer: order.trail.includes(c),
    statement: c.statement,
    kind: c.kind,
    result: c.result,
    field: c.field,
    field_label: c.field_label,
    record: c.record,
    relation: { type: c.relation.type, directed: c.relation.directed, label: c.relation.label, documentation: c.relation.documentation },
    values: c.panels.map((panel) => ({
      role: panel.role,
      publisher: panel.publisher,
      record: panel.record,
      value: panel.value,
      value_present: panel.value_present,
      published_at: panel.published_at,
      version_at: panel.effective_at,
      retrieved_at: panel.observed_at,
      url: panel.url,
      evidence: panel.evidence_ref ? (numbers.get(panel.evidence_ref) ?? null) : null,
    })),
    notes: [c.timing, ...c.notes].filter((note): note is string => Boolean(note)),
  }));
  return {
    schema: REPORT_SCHEMA,
    engine: { name: "NGBSE20.3", repository: manifest.repository, commit: manifest.commit, rules: finding.schema },
    status: finding.final ? "final" : "interim",
    checked_at: finding.observed_at,
    scope: finding.scope,
    conclusion: finding.conclusion,
    claims,
    evidence: finding.evidence.map((e) => ({
      number: numbers.get(e.ref) ?? null,
      ref: e.ref,
      publisher: e.publisher,
      record: e.record,
      field: e.field,
      value: e.recorded_value,
      version_at: e.version_at,
      retrieved_at: e.retrieved_at,
      source_url: e.source_url,
      fixed_version: e.commit,
      sha256: e.sha256,
      fragment: e.fragment,
    })),
    coverage: finding.coverage,
    source_status: finding.sources,
    limitations: [finding.conclusion?.limit ?? "", ...finding.not_established].filter((item) => item !== ""),
    finding,
  };
}

// Mirror of PUBLIC_HOSTS in backend/sil_explorer/validate.py: a report file is untrusted, so its links are checked again.
const PUBLIC_HOSTS = new Set([
  "github.com", "api.github.com", "raw.githubusercontent.com", "nvd.nist.gov", "services.nvd.nist.gov", "www.cve.org",
  "cveawg.mitre.org", "osv.dev", "api.osv.dev", "api.first.org", "www.cisa.gov", "google.github.io", "docs.github.com",
]);

function safeUrl(value: string | null): boolean {
  if (value === null) return true;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && PUBLIC_HOSTS.has(url.hostname) && url.username === "";
  } catch {
    return false;
  }
}

const reportSchema = z.object({ schema: z.literal(REPORT_SCHEMA), finding: findingSchema });

/** Reads a report file. Returns the finding it holds, or null when the file is not a report or links anywhere else. */
export function readReport(text: string): Finding | null {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return null;
  }
  const parsed = reportSchema.safeParse(raw);
  if (!parsed.success) return null;
  const f = parsed.data.finding;
  const links = [
    ...f.comparisons.flatMap((c) => [c.relation.documentation, ...c.panels.map((p) => p.url)]),
    ...f.evidence.map((e) => e.source_url),
    ...f.records.map((r) => r.url),
    f.conclusion?.relation_url ?? null,
  ];
  const refs = new Set(f.evidence.map((e) => e.ref));
  const known = f.comparisons.every((c) => c.panels.every((p) => p.evidence_ref === null || refs.has(p.evidence_ref)));
  return links.every(safeUrl) && known ? f : null;
}
