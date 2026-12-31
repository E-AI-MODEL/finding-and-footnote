// One checked finding, three ways to take it along: the summary to copy, the full report to read without the app
// and the complete data bundle. All three are built here from the same finding and carry the same evidence numbers.
import { deferredTasks, sameKind } from "./sil.groups";
import { carriedLines } from "./sil.carried";
import type { InquiryLog } from "./sil.inquiry";
import { publicationsLines } from "./sil.publications";
import { newsHead, newsLines, newsRows } from "./sil.news";
import { storyLines } from "./sil.story";
import { goldLines, silentGaps } from "./sil.gold";
import { alertLines, highAlerts, nuggetName, nuggetStatus, otherNuggets, passageBlock, placeText, scanText, isBareAddress } from "./sil.alert";
import { z } from "zod";

import { manifest } from "./engine/manifest";
import { ALWAYS, brief } from "./sil.brief";
import { startPoints } from "./sil.start";
import { changeAge, formatMoment, panelLabel, periodText } from "./sil.format";
import { inquiryOverview } from "./sil.overview";
import { RESULT, TERMINOLOGY } from "./sil.labels";
import { findingSchema, reportEngineSchema, type ReportEngine, type Comparison, type Conclusion, type Coverage, type Finding } from "./sil.schema";
import { staleText } from "./sil.stale";
import { fieldLabel, groupComparisons, keyFacts, terminologyOnly, timeline, versionRows, versionsComparisons, vulnerabilityName } from "./sil.summary";

export const REPORT_SCHEMA = "sil-explorer/report/v3";

export const ANSWER: Record<Conclusion["outcome"], string> = {
  same_value: "Same value",
  other_value: "Different value",
  changed: "Changed",
  value_not_found: "Value not found in the versions checked",
  not_established: "Not established",
};

export const RELATION: Record<Conclusion["relation"], string> = {
  documented: "Proven propagation (documented)",
  documented_reverse: "Documented in the opposite direction",
  same_record: "Version change of one record",
  observed_only: "Compared; propagation not proven",
  not_established: "Not established",
};

export const COVERAGE: Record<Coverage["state"], { text: string }> = {
  examined: { text: "Checked" },
  partly: { text: "Partly checked" },
  not_examined: { text: "Not checked" },
  not_found: { text: "Nothing found" },
};

type ScopeLike = { identifiers: readonly string[]; keywords: readonly string[]; focus: readonly string[]; publishers: readonly string[]; directed: boolean; window_days: number | null; window_hours?: number | undefined };

/** The query as it was understood, in a few words: what, which field, which publications, which period. */
export function scopeParts(scope: ScopeLike): string[] {
  const subject = scope.identifiers.length > 0 ? scope.identifiers.join(", ") : scope.keywords.length > 0 ? scope.keywords.join(" ") : "Recent changes";
  return [
    subject,
    scope.focus.join(", "),
    scope.publishers.join(scope.directed ? " → " : " and "),
    periodText(scope),
  ].filter((part) => part !== "");
}

/** The fixed number of each piece of evidence in a finding: E1, E2, ... in the order the finding holds them. */
export function evidenceNumbers(finding: Pick<Finding, "evidence">): Map<string, string> {
  return new Map(finding.evidence.map((e, i) => [e.ref, `E${i + 1}`]));
}

/** The comparisons in reading order: the ones that carry the answer, the rest of the query, then what lies outside it. */
export function claimOrder(finding: Pick<Finding, "comparisons" | "conclusion">): { trail: Comparison[]; asked: Comparison[]; aside: Comparison[] } {
  const ids = finding.conclusion?.trails ?? [];
  const trail = ids.flatMap((id) => finding.comparisons.filter((c) => c.id === id));
  const rest = finding.comparisons.filter((c) => !ids.includes(c.id));
  return { trail, asked: rest.filter((c) => c.relevant), aside: rest.filter((c) => !c.relevant) };
}

/** What one comparison says about how its two sides relate: a version change, a proven hand-over or a mere comparison. */
export function relationText(c: Comparison): string {
  if (c.kind === "revision") return "Version change (same source, earlier and later version)";
  if (c.relation.directed) return `Proven propagation: ${c.relation.label}`;
  return "Compared; propagation not proven";
}

/** Where a new reference may come from: the same address stood in the CVE record first. */
export function originText(o: NonNullable<Comparison["origin"]>): string {
  const many = o.added.length > 1;
  return `${o.record} gained the same ${many ? `${o.added.length} references` : "reference"} in its CVE record on ${formatMoment(o.version_at) ?? o.version_at}${o.containers.length > 0 ? `, added by ${o.containers.join(", ")}` : ""}, before the advisory did. That the advisory took ${many ? "them" : "it"} from there is not proven.`;
}

export function resultText(c: Comparison): { text: string; sign: string } {
  return terminologyOnly(c) ? TERMINOLOGY : RESULT[c.result];
}

/** The date in a report's file name: the day the check was made. */
export function reportName(finding: Pick<Finding, "observed_at">, id: string): string {
  return `sil-explorer-${id.slice(0, 8)}-${finding.observed_at.slice(0, 10)}`;
}

export function reportTitle(finding: Finding): string {
  return vulnerabilityName(finding) ?? scopeParts({ ...finding.scope, focus: [], publishers: [] })[0] ?? "Result";
}

function coverageLine(coverage: readonly Coverage[]): string {
  return coverage.map((c) => `${c.publisher}: ${c.detail.charAt(0).toLowerCase()}${c.detail.slice(1)}`).join("; ");
}

/** The text behind "Copy summary": the conclusion never travels without its limitation and its sources. */
export function copySummary(finding: Finding, imported = false): string {
  const news = (finding.fixes ?? [])[0];
  if (news) return [`${newsHead(news)}: ${news.title}`, ...newsRows(news).map(([label, text]) => `${label}: ${text}`), ...news.steps.map((x) => x.url).filter(Boolean)].join("\n");
  const c = finding.conclusion;
  if (!c) return imported ? finding.answer + "\nOpened from a report file; not rechecked." : finding.answer;
  const numbers = evidenceNumbers(finding);
  const others = otherNuggets(finding).length;
  const lines = [
    ...highAlerts(finding).map((n) => `TO CHECK, NOT CONFIRMED YET: ${nuggetName(n)}. ${nuggetStatus(n)}\n${n.passage}\n${n.places.map(placeText).join("\n")}`),
    ...(others > 0 ? [`${others} other ${others === 1 ? "find" : "finds"} of unusual text; see "Unusual text" in the report.`] : []),
    ...(finding.gold ?? []).map((n) => `Golden nugget: ${n.title}`),
    ...silentGaps(finding).slice(0, 3).map((c) => `Silently missing: ${c.title}`),
    c.sentence,
  ];
  if (c.limit) lines.push(`Note: ${c.limit}`);
  for (const claim of claimOrder(finding).trail.slice(0, 1)) {
    claim.panels.forEach((panel, i) => {
      const moment = formatMoment(panel.effective_at);
      const number = panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined;
      const value = panel.value.length > 300 ? `${panel.value.slice(0, 300)}…` : panel.value;
      lines.push(`- ${panelLabel(claim.kind, panel.role, i, panel.channel)}, ${panel.publisher}: ${value}${moment ? ` (version of ${moment})` : ""}${number ? ` [${number}]` : ""} ${panel.url}`);
    });
    lines.push(`Source relation: ${c.relation_text}${c.relation_url ? ` ${c.relation_url}` : ""}`);
  }
  if (finding.coverage.length > 0) lines.push(`Checked: ${coverageLine(finding.coverage)}.`);
  lines.push(`${imported ? "As recorded in the imported file (not rechecked)" : finding.final ? (finding.integrity?.verification.state === "verified" ? "Verified" : "Recorded (verification details unavailable)") : "Interim result"} on ${formatMoment(finding.observed_at) ?? finding.observed_at} with SIL Explorer.`);
  return lines.join("\n");
}

/** A value inside a Markdown table: one line, no cell breaks. */
function cell(value: string | null | undefined, max = 0): string {
  const text = (value ?? "").replaceAll("|", "\\|").replaceAll(/\s+/g, " ").trim();
  return max > 0 && text.length > max ? `${text.slice(0, max)}…` : text || "–";
}

function table(head: string[], rows: string[][]): string[] {
  return [`| ${head.join(" | ")} |`, `| ${head.map(() => "---").join(" | ")} |`, ...rows.map((row) => `| ${row.join(" | ")} |`)];
}

/** Items that say exactly the same, taken together so the report says it once. Order is kept. */
function alike<T>(items: readonly T[], key: (item: T) => string): { first: T; same: T[] }[] {
  const groups = new Map<string, { first: T; same: T[] }>();
  for (const item of items) {
    const group = groups.get(key(item));
    if (group) group.same.push(item);
    else groups.set(key(item), { first: item, same: [item] });
  }
  return [...groups.values()];
}

function detailLines(c: Comparison, n: number, numbers: Map<string, string>): string[] {
  const lines = ["", `#### ${n}. ${c.statement || `${fieldLabel(c.field, c.field_label)} (${c.record})`}`, ""];
  lines.push(`- Result: ${resultText(c).text} · ${fieldLabel(c.field, c.field_label)} · ${c.record}${c.relevant ? "" : " · outside the query"}`);
  const stale = staleText(c);
  if (stale) lines.push(`- How long: ${stale}`);
  lines.push(`- Relation: ${relationText(c)}${c.relation.directed && c.relation.documentation ? ` (documentation: ${c.relation.documentation})` : ""}`);
  c.panels.forEach((panel, i) => {
    const dates = [
      ["published", formatMoment(panel.published_at)],
      ["version of", formatMoment(panel.effective_at)],
      ["retrieved", formatMoment(panel.observed_at)],
    ].flatMap(([name, value]) => (value ? [`${name} ${value}`] : []));
    const number = panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined;
    lines.push(`- ${panelLabel(c.kind, panel.role, i, panel.channel)}, ${panel.publisher}: ${panel.value.replaceAll(/\s+/g, " ")}`);
    lines.push(`  ${[...dates, number ? `evidence ${number}` : "no evidence item: the value was not found"].join(" · ")}`);
    lines.push(`  ${panel.url}`);
  });
  if (c.origin) lines.push(`- Possible origin: ${originText(c.origin)} ${c.origin.url} (SHA-256 of the two captured versions: ${c.origin.captures.join(", ")})`);
  for (const note of [c.timing, changeAge(c), ...c.notes]) if (note) lines.push(`- Note: ${note}`);
  return lines;
}

function summaryRow(c: Comparison, n: number, numbers: Map<string, string>): string[] {
  const refs = c.panels.flatMap((p) => (p.evidence_ref ? [numbers.get(p.evidence_ref) ?? ""] : [])).filter(Boolean);
  return [
    String(n),
    cell(fieldLabel(c.field, c.field_label)),
    cell(c.record),
    cell(resultText(c).text),
    cell(c.panels.map((p, i) => `${panelLabel(c.kind, p.role, i, p.channel)} ${p.publisher}: ${p.value}`).join(" / ")),
    cell(relationText(c)),
    cell(refs.join(", ")),
  ];
}

/** The checked finding as a full report that can be read and checked without the app. Adds nothing that is not in the finding. */
/** Unusual text in a source is reported in full: that is what the check is for. Nothing is masked. */
function nuggetLines(finding: Finding): string[] {
  const rows = finding.nuggets ?? [];
  const scan = scanText(finding);
  if (rows.length === 0) return scan ? ["### Unusual text", "", scan, ""] : [];
  return ["### Unusual text", "", `Text inside a source that nobody asked for. A reason to look, not proof of an attack or a leak. ${scan ?? ""}`, "",
    ...rows.filter((n) => !isBareAddress(n)).flatMap((n) => [`#### ${nuggetName(n)}`, "", `Status: ${nuggetStatus(n)}`, "", ...passageBlock(n), "", ...n.places.map((p) => `- Source: ${placeText(p)} (SHA-256 of the captured file: ${p.sha256})`),
      `- Others: ${n.others}`, `- Why it matters: ${n.why}`, `- Harmless if: ${n.harmless}.`, `- Next step: ${n.next}`, ""]),
    ...(rows.some(isBareAddress) ? ["#### E-mail addresses in data fields", "", "Such as the author of a commit or the source of a record. Not searched for elsewhere.", "",
      ...rows.filter(isBareAddress).flatMap((n) => [`- ${n.passage.trim()}`, ...n.places.map((p) => `  - Source: ${placeText(p)} (SHA-256 of the captured file: ${p.sha256})`)]), ""] : [])];
}

export function findingToMarkdown(finding: Finding, engine?: ReportEngine | null): string {
  const c = finding.conclusion;
  const numbers = evidenceNumbers(finding);
  const scope = finding.scope;
  const groups = groupComparisons(finding.comparisons);
  const versions = versionsComparisons(finding);
  const facts = keyFacts(finding);
  const times = timeline(finding);
  const summary = brief(finding);
  const lines = [
    ...newsLines(finding),
    ...alertLines(finding),
    `# SIL Explorer report: ${reportTitle(finding)}`,
    "",
    `${engine !== undefined ? "Recorded in the imported file (not rechecked)" : finding.final ? (finding.integrity?.verification.state === "verified" ? "Journal and captures verified" : "Recorded (verification details unavailable)") : "Interim result of a running check"} on ${formatMoment(finding.observed_at) ?? finding.observed_at}. ${engine === undefined ? "Engine NGBSE20.3 at commit " + (finding.integrity?.engine_commit ?? manifest.commit) : engine === null ? "Original engine not recorded." : "Reported engine " + engine.name + " at commit " + engine.commit + "."}`,
    "",
    "## 1. Executive summary",
    "",
    `**${summary.headline}**`,
    ...storyLines(finding),
    ...([["What was found", summary.found], ["What is uncertain", summary.uncertain], ["What you can do", summary.next]] as const).flatMap(([title, items]) => (items.length > 0 ? ["", `### ${title}`, "", ...items.map((item) => `- ${item}`)] : [])),
    ...(finding.final && startPoints(finding).length > 0 ? ["", "### Where to start", "", ...startPoints(finding).map((p) => `- ${p.title} ${p.why}${p.quote ? ` ${p.quote}` : ""}`)] : []),
    "",
    `${ALWAYS} Everything below is the evidence behind this summary.`,
    "",
    ...goldLines(finding),
    ...publicationsLines(finding),
    ...carriedLines(finding),
    "### Full answer and scope",
    "",
    ...(finding.scope.mode === "nuggets" && finding.fixes?.[0] ? [`${finding.fixes[0].title} ${finding.fixes[0].said}`, ""] : []),
    c ? c.sentence : finding.answer,
    ...silentGaps(finding).slice(0, 3).flatMap((g) => ["", `Silently missing: ${g.title}`]),
  ];
  if (c) {
    lines.push("", `Note: ${c.limit || "none beyond the checked scope."}`);
    lines.push("", `- Outcome: ${ANSWER[c.outcome]}`);
    lines.push(`- Source relation: ${RELATION[c.relation]}. ${c.relation_text}${c.relation_url ? ` Documentation: ${c.relation_url}` : ""}`);
    lines.push(`- Scope checked: ${c.reach}`);
  }
  lines.push(
    `- Query: ${scope.identifiers.length > 0 ? scope.identifiers.join(", ") : scope.keywords.length > 0 ? scope.keywords.join(" ") : "recent changes, no ID or product named"}`,
    `- Field asked: ${scope.focus.length > 0 ? scope.focus.join(", ") : "not limited to one field"}`,
    `- Sources named: ${scope.publishers.length > 0 ? scope.publishers.join(scope.directed ? " → " : ", ") : "none"}`,
    `- Window: changes of the ${periodText(scope) || `last ${scope.window_days} days`}`,
  );
  if (scope.examined_records.length > 0) lines.push(`- Records checked: ${scope.examined_records.join(", ")}`);
  if (scope.mode === "keyword" && scope.matched > scope.examined_records.length && scope.examined_records.length > 0) lines.push(`- The search matched ${scope.matched} records; records checked within the search limits: ${scope.examined_records.join(", ")}.`);
  lines.push("", "### Key facts", "");
  if (facts.length === 0) lines.push("No key facts were recorded for this query.");
  else lines.push(...table(["Fact", "Value", "Source", "Sources agree"], facts.map((f) => [cell(f.label), cell(f.value), cell(`${f.source} ${f.url}`), f.differs ? "no" : "yes"])));

  lines.push("", "## 2. Comparison", "");
  lines.push(`${groups.discrepancies.length} cross-source ${groups.discrepancies.length === 1 ? "discrepancy" : "discrepancies"}, ${groups.changes.length} version ${groups.changes.length === 1 ? "change" : "changes"}, ${groups.terminology.length} terminology ${groups.terminology.length === 1 ? "difference" : "differences"}, ${groups.equal.length} equal, ${groups.other.length} other.`);
  const ordered = [...groups.discrepancies, ...groups.changes, ...groups.terminology, ...groups.equal, ...groups.other];
  const head = ["#", "Field", "Record", "Result", "Values", "Relation", "Evidence"];
  let n = 0;
  const section = (title: string, list: Comparison[], offset: number) => {
    if (list.length === 0) return;
    lines.push("", `### ${title}`, "", ...table(head, list.map((item, i) => summaryRow(item, offset + i + 1, numbers))));
  };
  section("Cross-source discrepancies", groups.discrepancies, 0);
  section("Version changes", groups.changes, groups.discrepancies.length);
  section("Terminology differences (same level)", groups.terminology, groups.discrepancies.length + groups.changes.length);
  section("Equal values", groups.equal, groups.discrepancies.length + groups.changes.length + groups.terminology.length);
  section("Other comparisons", groups.other, ordered.length - groups.other.length);
  if (ordered.length === 0 && versions.length === 0) lines.push("", "Nothing could be compared.");
  for (const comparison of versions) {
    lines.push("", `### Affected versions: ${comparison.record}`, "", comparison.statement, "");
    lines.push(...table(["Source", "Product", "Affected range", "Fixed in", "Version date"], versionRows(comparison).map((r) => [cell(r.source), cell(r.product), cell(r.range), cell(r.fixed), cell(r.date)])));
    if (comparison.analysis?.shared_versions) lines.push("", `Version strings present in every source representation: ${comparison.analysis.shared_versions.join(", ") || "none"}.`);
  }
  if (ordered.length > 0 || versions.length > 0) {
    lines.push("", "### Details per comparison");
    // Equal values are complete in the table above; repeating each one in full made up most of the report.
    const detailed = ordered.length > groups.equal.length ? ordered.filter((item) => !groups.equal.includes(item)) : ordered.slice(0, 3);
    for (const item of ordered) {
      n += 1;
      if (detailed.includes(item)) lines.push(...detailLines(item, n, numbers));
    }
    if (detailed.length < ordered.length) lines.push("", `${ordered.length - detailed.length} equal comparisons are in the table above and in full in the JSON export.`);
  }

  lines.push("", "## 3. Sources checked", "");
  if (times.length > 1) lines.push(`Publication timeline (order in time, not a propagation path): ${times.map((t) => `${t.label} (${t.shown})`).join(" · ")}`, "");
  if (finding.coverage.length > 0) lines.push(...table(["Source", "State", "Detail"], finding.coverage.map((entry) => [cell(entry.publisher), COVERAGE[entry.state].text, cell(entry.detail)])));
  else lines.push("Not recorded per source.");
  lines.push("", "### API call summary", "");
  lines.push(...table(["Publisher", "Host", "Retrieved", "Failed"], finding.sources.map((s) => [cell(s.publisher), cell(s.host), String(s.retrieved), cell(s.problems.map((p) => `${p.count} × ${p.status}`).join(", "))])));
  lines.push("", `${finding.counts.requests} requests in total, ${finding.counts.observations} recorded values, ${finding.counts.rounds} ${finding.counts.rounds === 1 ? "round" : "rounds"}.`);
  lines.push("", ...nuggetLines(finding), "### Not established", "");
  if (finding.not_established.length === 0) lines.push("No further points.");
  for (const item of finding.not_established) lines.push(`- ${item}`);
  if (finding.open_questions.length > 0) {
    lines.push("", "### Open questions", "");
    for (const q of finding.open_questions) lines.push(`- ${q.text}`);
  }

  if (finding.integrity) {
    const i = finding.integrity;
    lines.push("", "### Audit integrity", "", `- Validated: ${i.validated}; retained: ${i.retained}; rejected: ${i.rejected}; omitted: ${i.omitted_by_safety_limit}.`,
      `- Comparison completeness: ${i.complete}; full values unavailable: ${i.full_values_unavailable}.`,
      `- Verification: ${i.verification.state}; SHA-256: ${i.sha256_audit}.`,
      "Full audit values are preserved in JSON; this Markdown file is a readable representation.");
  }
  if (finding.review) {
    lines.push("", "### Blindspot review (engine self-review)", "");
    for (const { same: items, first: item } of alike(finding.review.blindspots, (b) => JSON.stringify([b.level, b.level_reasons, b.alternative_explanations, b.counter_checks, b.evidence_limits, b.chain_functions]))) {
      lines.push(`- ${items.map((b) => `${b.record} (review ID: ${b.id})`).join(", ")}: ${item.level}`, ...[...item.level_reasons, ...item.alternative_explanations, ...item.counter_checks, ...item.evidence_limits].map(line => `  - ${line}`));
      if (item.chain_functions.length) lines.push(`  - Chain functions: ${item.chain_functions.join(", ")}`);
    }
    if (finding.review.gatekeeper.length) {
      lines.push("", "#### Gatekeeper decisions", "");
      for (const { same: rows, first: d } of alike(finding.review.gatekeeper, (g) => `${g.round}|${g.gap_type}|${g.decision}`)) {
        lines.push(`- Round ${d.round}: ${d.gap_type} · ${d.decision} (${rows.reduce((sum, g) => sum + g.gaps, 0)} gaps, ${rows.reduce((sum, g) => sum + g.tasks, 0)} tasks)`);
      }
    }
    if (finding.review.follow_up_tasks.length) {
      lines.push("", "#### Review follow-up questions", "");
      for (const task of finding.review.follow_up_tasks) lines.push(`- ${task.record}: ${task.text}`);
    }
  }
  if (finding.external_sources?.length) {
    lines.push("", "### Additional publisher checks", "", ...table(["Source", "CVE", "State", "Detail"],
      finding.external_sources.map(s => [cell(s.publisher), cell(s.record), cell(s.status), cell(s.detail)])));
  }
  if (finding.inquiry) {
    const r = finding.inquiry;
    lines.push("", "### Agent Discovery report", "", `${r.evaluated} drafted, ${r.omitted_by_budget} deferred; ${r.requests}/${r.request_limit} requests. Stop reason: ${r.stop_reason}. Report SHA-256: ${r.sha256}.`, "No loss is established by an inquiry.");
    for (const same of sameKind(r.inquiries, (q) => q)) {
      const q = same[0];
      if (!q) continue;
      if (same.length > 1) lines.push(`- ${same.length} questions of the same kind:`, ...same.map((s) => `  - ${s.subject ?? "Source question"}: ${s.open_question}`));
      else lines.push(`- ${q.subject ?? "Source question"}: ${q.open_question}`);
      lines.push(`  - Hypothesis: ${q.hypothesis}`, `  - Next step: ${q.next_step}`, `  - Evidence status: ${q.evidence_status_now}; chain functions: ${q.chain_positions.join(", ") || "not established"}.`);
    }
    for (const q of r.deferred) lines.push(`- Deferred: ${q.subject ?? "Source question"}: ${q.question}`);
    for (const line of deferredTasks(r.deferred_tasks)) lines.push(`- Deferred task: ${line}`);
  }
  lines.push("", "## 4. Evidence", "");
  if (finding.evidence.length === 0) lines.push("None.");
  else
    lines.push(
      ...table(
        ["ID", "Source", "Field", "Value", "Version date", "Retrieved", "Commit / SHA-256", "Link"],
        finding.evidence.map((e) => [
          numbers.get(e.ref) ?? e.ref,
          cell(`${e.publisher} (${e.record})`),
          cell(e.field_label),
          cell(e.recorded_value),
          cell(e.version_at),
          cell(e.retrieved_at),
          cell([e.commit ? `commit ${e.commit}` : "no fixed commit", e.sha256 ? `sha256 ${e.sha256}` : ""].filter(Boolean).join("; ")),
          cell(e.source_url),
        ]),
      ),
    );
  lines.push("", "---", "", "This report stands on its own. A link to a result in SIL Explorer only works in the browser that ran the check.");
  return `${lines.filter((line, i) => !(line === "" && lines[i - 1] === "")).join("\n")}\n`;
}

/** The complete audit bundle: stable English keys, the same evidence numbers, and the checked finding itself, unredacted. */
const claimNotes = (c: Comparison, age: string | null): string[] => [c.timing, age, ...c.notes].filter((note): note is string => Boolean(note));

export function findingToExport(finding: Finding, engine?: ReportEngine | null) {
  if (!findingSchema.safeParse(finding).success || finding.counts.comparisons !== finding.comparisons.length ||
      new Set(finding.comparisons.map(c => c.id)).size !== finding.comparisons.length ||
      new Set(finding.evidence.map(e => e.ref)).size !== finding.evidence.length) {
    throw new Error("Incomplete audit export: inconsistent finding");
  }
  const numbers = evidenceNumbers(finding);
  const order = claimOrder(finding);
  const versions = versionsComparisons(finding);
  const claims = [...order.trail, ...order.asked, ...order.aside].map((c, i) => ({
    number: i + 1,
    id: c.id,
    in_query: c.relevant,
    carries_answer: order.trail.includes(c),
    statement: c.statement,
    kind: c.kind,
    result: c.result,
    terminology_only: terminologyOnly(c),
    sil_classification: c.sil_classification ?? null,
    field: c.field,
    field_label: fieldLabel(c.field, c.field_label),
    record: c.record,
    relation: { type: c.relation.type, directed: c.relation.directed, label: c.relation.label, documentation: c.relation.documentation },
    values: c.panels.map((panel, index) => ({
      role: panel.role,
      role_label: panelLabel(c.kind, panel.role, index, panel.channel),
      publisher: panel.publisher,
      channel: panel.channel,
      record: panel.record,
      value: panel.value,
      value_display: panel.value,
      evidence_ref: panel.evidence_ref,
      value_present: panel.value_present,
      published_at: panel.published_at,
      version_at: panel.effective_at,
      retrieved_at: panel.observed_at,
      url: panel.url,
      evidence: panel.evidence_ref ? (numbers.get(panel.evidence_ref) ?? null) : null,
    })),
    notes: claimNotes(c, changeAge(c)),
    ...(c.origin ? { possible_origin: c.origin } : {}),
    analysis: c.analysis,
  }));
  return {
    schema: REPORT_SCHEMA,
    // First in the file, so nobody has to scroll for it. Taken from "nuggets" below.
    ...(highAlerts(finding).length > 0 ? { high_alert: highAlerts(finding).map((n) => ({ alert: nuggetName(n), status: nuggetStatus(n), passage: n.passage, places: n.places, do_now: n.next })) } : {}),
    engine: engine === undefined ? { name: "NGBSE20.3", repository: manifest.repository, commit: finding.integrity?.engine_commit ?? manifest.commit, rules: finding.schema } : engine,
    status: finding.final ? "final" : "interim",
    outcome: finding.outcome,
    checked_at: finding.observed_at,
    title: reportTitle(finding),
    scope: finding.scope,
    conclusion: finding.conclusion,
    key_facts: keyFacts(finding).map((f) => ({ key: f.key, label: f.label, value: f.value, source: f.source, url: f.url, sources_agree: !f.differs })),
    publication_timeline: timeline(finding).map((t) => ({ source: t.label, published_at: t.at, url: t.url })),
    affected_versions: versions.flatMap((comparison) => versionRows(comparison).map((r) => ({ record: comparison.record, source: r.source, product: r.product, affected_range: r.range, fixed_in: r.fixed, version_date: r.date, url: r.url }))),
    claims,
    integrity: finding.integrity ?? null,
    review: finding.review ?? null,
    ...(finding.inquiry ? { inquiry: finding.inquiry } : {}),
    external_sources: finding.external_sources ?? [],
    ...(finding.gold ? { gold: finding.gold } : {}),
    ...(finding.chains ? { chains: finding.chains } : {}),
    ...(finding.chains_omitted ? { chains_omitted: finding.chains_omitted } : {}),
    ...(finding.carried ? { carried: finding.carried } : {}),
    ...(finding.publications ? { publications: finding.publications } : {}),
    ...(finding.fixes ? { fixes: finding.fixes } : {}),
    ...(finding.stories ? { stories: finding.stories } : {}),
    ...(finding.nuggets ? { nuggets: finding.nuggets } : {}),
    ...(finding.nugget_scan ? { nugget_scan: finding.nugget_scan } : {}),
    evidence: finding.evidence.map((e) => ({
      number: numbers.get(e.ref) ?? null,
      ref: e.ref,
      publisher: e.publisher,
      record: e.record,
      field: e.field,
      field_label: e.field_label,
      value: e.recorded_value,
      value_full: e.value_full ?? null,
      value_display: e.value_display ?? null,
      value_sha256: e.value_sha256 ?? null,
      value_len: e.value_len ?? null,
      truncated_for_display: e.truncated_for_display ?? null,
      recovery: e.recovery ?? "unknown",
      version_at: e.version_at,
      retrieved_at: e.retrieved_at,
      source_url: e.source_url,
      locator: e.locator,
      fixed_commit: e.commit,
      sha256: e.sha256,
      fragment: e.fragment,
    })),
    coverage: finding.coverage,
    source_calls: finding.sources,
    counts: finding.counts,
    limitations: [finding.conclusion?.limit ?? "", ...finding.not_established].filter((item) => item !== ""),
    open_questions: finding.open_questions,
    finding,
  };
}

// Mirror of PUBLIC_HOSTS in backend/sil_explorer/validate.py: a report file is untrusted, so its links are checked again.
const PUBLIC_HOSTS = new Set([
  "github.com", "api.github.com", "raw.githubusercontent.com", "nvd.nist.gov", "services.nvd.nist.gov", "www.cve.org",
  "cveawg.mitre.org", "osv.dev", "api.osv.dev", "api.first.org", "www.cisa.gov", "google.github.io", "docs.github.com", "euvdservices.enisa.europa.eu", "api.msrc.microsoft.com", "msrc.microsoft.com",
  "access.redhat.com", "ubuntu.com", "ftp.suse.com", "gitlab.com", "vulnerability.circl.lu",
]);

// Where a card may say what a product is, or how large an organisation is: the lists of backend/sil_explorer/products.py and organisations.py.
const ABOUT_HOSTS = new Set([
  ...PUBLIC_HOSTS, "endoflife.date", "formulae.brew.sh", "tradingeconomics.com", "stockanalysis.com", "mitre.github.io", "apache.org", "discuss.python.org", "nodejs.org",
  "www.reveliolabs.com", "en.wikipedia.org", "builtin.com", "tracxn.com", "www.zoominfo.com", "www.sap.com", "bullfincher.io",
]);

export function safeUrl(value: string | null, hosts = PUBLIC_HOSTS): boolean {
  if (value === null) return true;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && hosts.has(url.hostname) && url.username === "" && url.password === "" && (url.port === "" || url.port === "443");
  } catch {
    return false;
  }
}

// Reports saved before the bundle was extended (v1) hold the same finding and still open.
const reportSchema = z.object({ schema: z.enum(["sil-explorer/report/v1", "sil-explorer/report/v2", REPORT_SCHEMA]), finding: findingSchema, engine: reportEngineSchema.nullable().optional() });

/** Reads a report file. Returns the finding it holds, or null when the file is not a report or links anywhere else. */
// A Python object and a Zod object can serialize the same fields in different orders.
// Follow the shape of the validated projection. Arrays, missing fields and extra fields still matter.
function sameProjection(actual: unknown, expected: unknown): boolean {
  if (actual === expected) return true;
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && actual.length === expected.length &&
      expected.every((value: unknown, i: number) => sameProjection(actual[i], value));
  }
  if (!isObject(actual) || !isObject(expected)) return false;
  const keys = Object.keys(expected).filter((key) => expected[key] !== undefined);
  return keys.length === Object.keys(actual).length &&
    keys.every((key) => Object.hasOwn(actual, key) && sameProjection(actual[key], expected[key]));
}

export function readReportBundle(text: string): { finding: Finding; engine: ReportEngine | null } | null {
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
  links.push(...(f.external_sources ?? []).flatMap(s => s.panels.map(p => p.url)));
  links.push(...(f.chains ?? []).flatMap((c) => c.stations.map((s) => s.url || null)), ...f.comparisons.flatMap((c) => (c.origin ? [c.origin.url] : [])));
  if ((f.fixes ?? []).some((n) => (n.about ?? []).some((x) => !safeUrl(x.url, ABOUT_HOSTS)))) return null;
  links.push(...(f.fixes ?? []).flatMap((n) => [...n.steps, ...n.confirmed, ...n.behind].flatMap((x) => [x.url || null, x.file ?? null])));
  links.push(...(f.stories ?? []).flatMap((s) => [...s.steps, ...s.places].map((x) => x.url || null)));
  links.push(...(f.carried?.asked ?? []).map((row) => row.url));
  links.push(...(f.nuggets ?? []).flatMap((n) => n.places.map((p) => p.url || null)));
  if (f.schema === "sil-explorer/finding/v3" && parsed.data.schema === REPORT_SCHEMA) {
    // The full audit projection cannot disagree with the authoritative embedded finding.
    const expected = findingToExport(f, parsed.data.engine ?? null);
    if (!isObject(raw)) return null;
    const bundle = raw;
    // A file from before 31 December 2026 has the recorded words for the age of a change, which could contradict its dates.
    const byId = new Map(f.comparisons.map((c) => [c.id, c]));
    const recorded = expected.claims.map((claim) => { const c = byId.get(claim.id); return c ? { ...claim, notes: claimNotes(c, c.freshness) } : claim; });
    for (const key of ["claims", "evidence", "integrity", "review", "external_sources", "gold", "chains", "chains_omitted", "carried", "publications", "fixes", "stories", "nuggets", "nugget_scan", "high_alert", "inquiry"] as const) {
      if (!sameProjection(bundle[key], expected[key]) && !(key === "claims" && sameProjection(bundle[key], recorded))) return null;
    }
  }
  const refs = new Set(f.evidence.map((e) => e.ref));
  const known = f.comparisons.every((c) => c.panels.every((p) => p.evidence_ref === null || refs.has(p.evidence_ref)));
  return links.every((link) => safeUrl(link)) && known ? { finding: f, engine: parsed.data.engine ?? null } : null;
}

export function readReport(text: string): Finding | null {
  return readReportBundle(text)?.finding ?? null;
}

/** Python canonical JSON: sorted keys, compact separators, ASCII escape sequences. */
function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonicalAudit(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(canonicalAudit).join(",") + "]";
  if (isObject(value)) {
    const object = value;
    return "{" + Object.keys(object).toSorted().map(key => canonicalAudit(key) + ":" + canonicalAudit(object[key])).join(",") + "}";
  }
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}

async function digest(text: string): Promise<string> {
  const data = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(data), b => b.toString(16).padStart(2, "0")).join("");
}

/** Integrity is internal consistency, not a signature or independent source authentication. */
export async function verifyAuditDigest(finding: Finding): Promise<boolean> {
  if (!finding.integrity) return finding.schema !== "sil-explorer/finding/v3";
  if (await digest(canonicalAudit({ comparisons: finding.comparisons, evidence: finding.evidence })) !== finding.integrity.sha256_audit) return false;
  if (finding.integrity.sha256_outcome !== undefined) {
    const covered = Object.fromEntries(Object.entries(finding).filter(([key]) => key !== "comparisons" && key !== "evidence" && key !== "integrity"));
    const told = { engine_commit: finding.integrity.engine_commit, finding: covered, sha256_audit: finding.integrity.sha256_audit, verification: finding.integrity.verification };
    if (await digest(canonicalAudit(told)) !== finding.integrity.sha256_outcome) return false;
  } else if (finding.integrity.engine_commit !== undefined || finding.publications || finding.stories || finding.fixes) {
    return false;       // both came together with the outcome digest, so a file without it was changed
  }
  if (finding.inquiry) {
    const {sha256, ...payload} = finding.inquiry;
    if (await digest(canonicalAudit(payload)) !== sha256) return false;
  }
  return (await Promise.all(finding.evidence.map(async e => e.value_full === null || e.value_full === undefined ?
    e.value_sha256 === null : await digest(e.value_full) === e.value_sha256))).every(Boolean);
}

/** The readable part of an export with a checksum of its own, so it can be told whether it still belongs to the evidence below it. */
export async function sealed(report: ReturnType<typeof findingToExport>) {
  return { ...report, sha256_projection: await digest(canonicalAudit(JSON.parse(JSON.stringify(report)))) };
}

/** Files from before this checksum existed have none, and still open. */
export async function verifyProjection(text: string): Promise<boolean> {
  try {
    const raw: unknown = JSON.parse(text);
    if (!isObject(raw) || raw["sha256_projection"] === undefined) return isObject(raw);
    const { sha256_projection, ...rest } = raw;
    return await digest(canonicalAudit(rest)) === sha256_projection;
  } catch {
    return false;
  }
}

/** Every check of Nuggets that is still on the device, with one checksum over the whole. Each result keeps its own checksums, and opens by itself as an audit file does. */
export async function newsExport(findings: Finding[]) {
  const runs: unknown = JSON.parse(JSON.stringify(findings));
  return {
    schema: "sil-explorer/news-log/v1",
    holds: "the finished checks of Nuggets that are still on this device; a result is kept for three days unless it was saved",
    runs: findings.map((f) => ({ run_id: f.run_id, observed_at: f.observed_at, news: (f.fixes ?? []).map((n) => n.id), golden_nuggets: (f.gold ?? []).map((n) => n.id), sha256_audit: f.integrity?.sha256_audit ?? null, sha256_outcome: f.integrity?.sha256_outcome ?? null })),
    sha256_log: await digest(canonicalAudit(runs)),
    findings,
  };
}

/** Everything Discovery keeps on the device: all runs, all questions and the reviewer's notes, with one checksum over the whole. */
export async function historyExport(board: InquiryLog) {
  const contents: unknown = JSON.parse(JSON.stringify(board));
  return {
    schema: "sil-explorer/inquiry-log/v1",
    holds: "all runs and questions of Discovery on this device",
    runs: board.findings.map((f) => ({ run_id: f.run_id, observed_at: f.observed_at, questions: f.inquiry?.inquiries.length ?? 0, sha256_audit: f.integrity?.sha256_audit ?? null, sha256_outcome: f.integrity?.sha256_outcome ?? null })),
    question_count: board.entries.length,
    overview: inquiryOverview(board),
    sha256_log: await digest(canonicalAudit(contents)),
    ...board,
  };
}
