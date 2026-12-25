// The first screen of a result: what was found, what is uncertain, what someone can do. The page and the Markdown
// report both show this same text. It is put together from the checked finding by fixed rules; no model writes it.
import { highAlerts } from "./sil.alert";
import { formatMoment } from "./sil.format";
import { plainQuestion } from "./sil.plain";
import { isSilent, silentGaps, type Chain, type Station } from "./sil.gold";
import { sourceWarnings } from "./sil.labels";
import { mainStory } from "./sil.story";
import { ratings, ratingTitle, sameBase, whatChanged } from "./sil.reading";
import type { Comparison, Finding } from "./sil.schema";
import { fieldLabel, groupComparisons, keyFacts, onlySmall, publisherName, versionsComparisons } from "./sil.summary";

export type Brief = { headline: string; found: string[]; uncertain: string[]; next: string[] };

/** True of every result, so it stands under each summary instead of taking a line in it. */
export const ALWAYS = "The sources show what was published, not whether it is right or what a security team saw or did.";

const METRICS: Record<string, { name: string; values: Record<string, string> }> = {
  AV: { name: "Attack vector", values: { N: "network", A: "adjacent network", L: "local", P: "physical" } },
  AC: { name: "Attack complexity", values: { L: "low", H: "high" } },
  PR: { name: "Privileges required", values: { N: "none", L: "low", H: "high" } },
  UI: { name: "User interaction", values: { N: "none", R: "required" } },
  S: { name: "Scope", values: { U: "unchanged", C: "changed" } },
  C: { name: "Confidentiality impact", values: { N: "none", L: "low", H: "high" } },
  I: { name: "Integrity impact", values: { N: "none", L: "low", H: "high" } },
  A: { name: "Availability impact", values: { N: "none", L: "low", H: "high" } },
};

function vector(value: string): Map<string, string> | null {
  if (!/^CVSS:3\.[01]\//.test(value)) return null;
  const parts = new Map(value.split("/").slice(1).flatMap((part): [string, string][] => {
    const [key = "", level = ""] = part.split(":");
    return key in METRICS ? [[key, level]] : [];
  }));
  return parts.size === 8 ? parts : null;
}

const sides = (c: Comparison) => ({ a: c.panels[0], b: c.panels.at(-1) });
const say = (values: Record<string, string>, level = "") => values[level] ?? level;
const show = (value: string) => formatMoment(/^\d{4}-\d{2}-\d{2}$/.test(value) ? value : null) ?? value;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const list = (items: readonly string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1) ?? ""}`);

/** What two CVSS 3 vectors disagree on, in words. Null when the values are not two complete base vectors. */
export function cvssDifference(c: Comparison): string | null {
  const { a, b } = sides(c);
  const left = vector(a?.value ?? "");
  const right = vector(b?.value ?? "");
  if (!a || !b || !left || !right) return null;
  const [nameA, nameB] = c.kind === "revision" ? ["the earlier version", "the later version"] : [publisherName(a.publisher), publisherName(b.publisher)];
  const differ = Object.entries(METRICS).filter(([key]) => left.get(key) !== right.get(key));
  if (differ.length === 0) return null;
  const text = differ.map(([key, m]) => `${m.name} is “${say(m.values, left.get(key))}” in ${nameA} and “${say(m.values, right.get(key))}” in ${nameB}`);
  return `${text.join("; ")}. ${differ.length === 8 ? "" : `The other ${plural(8 - differ.length, "base metric")} ${8 - differ.length === 1 ? "is" : "are"} the same.`}`.trim();
}

const lowerFirst = (text: string) => (/^[A-Z][a-z]/.test(text) ? text.charAt(0).toLowerCase() + text.slice(1) : text);

/** The comparison that carries the answer, and only if the recorded conclusion is about it. */
function lead(finding: Finding): Comparison | null {
  const id = finding.conclusion?.trails[0];
  return finding.comparisons.find((c) => c.id === id) ?? null;
}

function headline(finding: Finding, top: Comparison | null): string {
  const sentence = finding.conclusion?.sentence ?? finding.answer;
  if (!top || (sentence.length <= 130 && !sentence.includes("CVSS:"))) return sentence;
  const { a, b } = sides(top);
  if (top.kind === "plain" && top.result === "not_directly_comparable" && a && b) return `${publisherName(a.publisher)} and ${publisherName(b.publisher)} score ${top.record} with different CVSS versions, so the scores cannot be compared.`;
  const field = lowerFirst(fieldLabel(top.field, top.field_label));
  if (top.kind === "revision") return `${a ? publisherName(a.publisher) : "A source"} changed the ${field} of ${top.record}.`;
  if ((top.kind !== "plain" && top.kind !== "lineage") || !a || !b) return sentence;
  return `${publisherName(a.publisher)} and ${publisherName(b.publisher)} show ${top.result === "equal" ? "the same" : "a different"} ${field} for ${top.record}.`;
}

/** The two values behind the headline, when the headline does not hold them itself. */
function values(top: Comparison | null, title: string): string[] {
  if (!top) return [];
  const what = whatChanged(top);
  if (what) return [what];
  if (sameBase(top)) return [`The base parts of the ${fieldLabel(top.field, top.field_label)} of ${top.record} are the same. One source adds temporal or environmental parts.`];
  const differs = cvssDifference(top);
  if (differs) return [differs];
  const { a, b } = sides(top);
  if (!a || !b || top.result === "equal" || a.value.length > 120 || b.value.length > 120 || (title.includes(a.value) && title.includes(b.value))) return [];
  const names = top.kind === "revision" ? ["Earlier", "Later"] : [publisherName(a.publisher), publisherName(b.publisher)];
  return [`${names[0] ?? ""}: ${show(a.value)}. ${names[1] ?? ""}: ${show(b.value)}.`];
}

function counted(finding: Finding): string[] {
  const g = groupComparisons(finding.comparisons);
  const parts = [
    ...(g.discrepancies.length > 0 ? [`${g.discrepancies.length} ${g.discrepancies.length === 1 ? "differs" : "differ"} between sources`] : []),
    ...(g.changes.length > 0 ? [`${g.changes.length} changed at one source`] : []),
    ...(g.terminology.length > 0 ? [`${g.terminology.length} ${g.terminology.length === 1 ? "uses" : "use"} another word for the same level`] : []),
    ...(g.equal.length > 0 ? [`${g.equal.length} ${g.equal.length === 1 ? "is" : "are"} equal`] : []),
    ...(g.other.length > 0 ? [`${g.other.length} cannot be judged as equal or different`] : []),
  ];
  if (parts.length === 0) return [];
  const small = g.changes.length > 0 && onlySmall(g.changes);
  return [`Of ${plural(finding.comparisons.length, "comparison")}, ${list(parts)}.${small ? ` ${g.changes.length === 1 ? "That change concerns" : "Those changes concern"} only reference links or spacing.` : ""}`];
}

const CISA = new Set(["kev-feed", "kev-git", "kev-csv"]);
type Listed = { records: string[]; name: string; added: string; due: string; passed: boolean };

/** The checked vulnerabilities that CISA lists as exploited, taken together when name and dates are the same. */
export function exploitedRecords(finding: Finding): Listed[] {
  // Only what CISA itself says counts: its own site first, then the newest version of its mirror. Never the copy of another source.
  const best = new Map<string, { value: string; own: boolean; at: string }>();
  const records = new Set<string>();
  for (const c of finding.comparisons) {
    if (!["listed", "date_added", "due_date", "vulnerability_name"].includes(c.field) || c.kind === "mention") continue;
    for (const panel of c.kind === "revision" ? c.panels.slice(-1) : c.panels) {
      if (!CISA.has(panel.channel) || !panel.value_present || panel.record !== c.record) continue;
      const key = `${c.record}|${c.field}`;
      const next = { value: panel.value, own: panel.channel === "kev-feed", at: panel.effective_at ?? "" };
      const known = best.get(key);
      if (!known || (next.own && !known.own) || (next.own === known.own && next.at > known.at)) best.set(key, next);
      records.add(c.record);
    }
  }
  const latest = [...records].map((record): [string, Record<string, string>] => [record, Object.fromEntries(["listed", "date_added", "due_date", "vulnerability_name"].flatMap((field) => {
    const found = best.get(`${record}|${field}`);
    return found ? [[field, found.value]] : [];
  }))]);
  const groups = new Map<string, Listed>();
  for (const [record, v] of latest) {
    if (v["listed"] !== "true") continue;
    const row = { name: v["vulnerability_name"] ?? "", added: v["date_added"] ?? "", due: v["due_date"] ?? "" };
    const key = JSON.stringify(row);
    groups.set(key, { ...row, records: [...(groups.get(key)?.records ?? []), record], passed: row.due !== "" && row.due < finding.observed_at.slice(0, 10) });
  }
  return [...groups.values()].toSorted((a, b) => (a.due || "9").localeCompare(b.due || "9"));
}

const exploitedLine = (e: Listed): string =>
  `Exploited according to CISA: ${list(e.records)}${e.name ? ` (${e.name})` : ""}${e.added ? `, listed since ${show(e.added)}` : ""}${e.due ? `. Due date for US federal agencies: ${show(e.due)}${e.passed ? ", which has passed" : ""}` : ""}.`;

type Delisted = { records: string[]; at: string };

/** Records that CISA took off its list and did not put back, taken together per moment. Only what answers the question. */
export function delistedRecords(finding: Finding): Delisted[] {
  const newest = new Map<string, Comparison>();
  for (const c of finding.comparisons) {
    if (c.kind !== "revision" || c.field !== "listed" || !c.relevant) continue;
    const known = newest.get(c.record);
    if (!known || (c.panels.at(-1)?.effective_at ?? "") > (known.panels.at(-1)?.effective_at ?? "")) newest.set(c.record, c);
  }
  const back = new Set(exploitedRecords(finding).flatMap((e) => e.records));
  const groups = new Map<string, string[]>();
  for (const [record, c] of newest) {
    if (c.panels.at(-1)?.value !== "false" || back.has(record)) continue;
    const at = (c.panels.at(-1)?.effective_at ?? "").slice(0, 10);
    groups.set(at, [...(groups.get(at) ?? []), record]);
  }
  return [...groups].map(([at, records]) => ({ at, records })).toSorted((a, b) => b.at.localeCompare(a.at));
}

const isIssue = (s: Station) => s.publisher.includes("(GitHub issue");

/** Per changed fact: who still shows the former value although the usual time to follow has passed. */
function formerValue(c: Chain): string[] {
  const held = c.stations.filter((s) => s.state === "stopped");
  const issues = held.filter(isIssue);
  const rows = held.filter((s) => !isIssue(s)).map((s) => `${s.publisher} (${lowerFirst(s.value)})`);
  if (issues.length > 0) rows.push(`${plural(issues.length, "public issue")} (${lowerFirst(issues[0]?.value ?? "")})`);
  return rows.length === 0 ? [] : [`Still the former value for ${c.record}, ${lowerFirst(c.label)}: ${list(rows)}.`];
}

/** The three short lists of the first screen. The most telling line first; no line is dropped for length. */
export function brief(finding: Finding): Brief {
  const top = lead(finding);
  // In an open search the reader named no record, so what is being exploited comes before everything else.
  const urgent = finding.scope.identifiers.length === 0 ? exploitedRecords(finding) : [];
  const records = urgent.flatMap((e) => e.records);
  const added = [...new Set((finding.inquiry?.inquiries ?? []).flatMap((q) => (q.origin === "new_kev" && q.subject && !records.includes(q.subject) ? [q.subject] : [])))];
  const passed = urgent.filter((e) => e.passed).flatMap((e) => e.records).length;
  const groups = groupComparisons(finding.comparisons);
  const silent = silentGaps(finding);
  // "Same value" above a gap that nothing points at would hide it: then the gap is the headline.
  const quiet = groups.discrepancies.length === 0 && (groups.changes.length === 0 || onlySmall(groups.changes)) && (finding.gold ?? []).length === 0;
  const delisted = delistedRecords(finding);
  const told = mainStory(finding);
  const off = delisted.flatMap((d) => d.records);
  const offName = off.length > 3 ? `${off.length} vulnerabilities` : list(off);
  const small = groups.discrepancies.length === 0 && onlySmall(groups.changes) && top?.kind === "revision";
  const rated = ratings(finding);
  // Two copies that agree are no headline while other sources rate the same vulnerability differently.
  const apart = quiet && groups.changes.length === 0 ? rated[0] : undefined;
  const title = urgent.length > 0
    ? `CISA lists ${records.length > 3 ? `${records.length} of the checked vulnerabilities` : list(records)} as exploited${passed > 0 ? `; the due date ${passed === records.length ? "" : `of ${passed} `}has passed` : ""}${off.length > 0 ? `, and took ${offName} off that list` : ""}.`
    : off.length > 0 ? `CISA took ${offName} off its list of exploited vulnerabilities.`
      : quiet && silent[0] ? silent[0].title
        // What a change means goes before the fact that a field changed. Another notation of one score never leads.
        : told && (finding.gold ?? []).length === 0 ? told.title
        : apart ? ratingTitle(apart)
        : small ? "No important change in the records that were compared: only reference links or spacing changed." : headline(finding, top);
  const followed = (finding.chains ?? []).filter((c) => !isSilent(c));
  const goldChains = new Set((finding.gold ?? []).map((n) => n.chain));
  const former = followed.filter((c) => !goldChains.has(c.id)).flatMap(formerValue);
  const waiting = [...new Set(followed.flatMap((c) => c.stations.filter((s) => s.state === "waiting" && !isIssue(s)).map((s) => s.publisher)))];
  // Only for a record that was taken back: there an old copy matters most, and an unread one must not look like a clean one.
  const unread = [...new Set(followed.filter((c) => c.subject === "listing").flatMap((c) => c.stations.filter((s) => s.state === "not_seen").map((s) => s.publisher)))];
  const facts = new Map(keyFacts(finding).map((f) => [f.key, f]));
  const exploited = facts.get("exploited");
  const due = facts.get("due");
  const listed = exploited?.value.startsWith("Yes") ?? false;
  const warnings = finding.final ? sourceWarnings(finding) : [];
  const questions = finding.inquiry?.inquiries ?? [];
  const agents = questions.filter((q) => q.origin.startsWith("agent_"));
  // Addresses are counted apart, so an ordinary contact address never leads the summary.
  const addresses = (finding.nuggets ?? []).filter((n) => n.kind === "nugget_email");
  const alarms = highAlerts(finding);
  const gold = finding.gold ?? [];
  // A list of possible explanations is no starting point for someone who opens the result.
  const first = questions.find((q) => q.status === "open" && q.origin !== "blindspot" && q.origin !== "claim_evidence" && !q.origin.startsWith("nugget_") && !q.fields.some((f) => f.startsWith("nvd_change:")));
  const loss = finding.conclusion?.loss;
  const recordName = finding.scope.identifiers.length === 1 ? finding.scope.identifiers[0] : undefined;

  const alarm = alarms[0];
  const stories = (finding.stories ?? []).filter((s) => s.title !== title);
  const found = [
    ...gold.map((n) => `Golden nugget: ${n.title}`),
    ...silent.slice(0, 2).map((c) => `Silently missing: ${c.title}`),
    ...(silent.length > 2 ? [`${plural(silent.length - 2, "more record leaves", "more records leave")} out products that their own text names.`] : []),
    ...urgent.map(exploitedLine),
    ...delisted.map((d) => `Taken off the CISA list of exploited vulnerabilities${d.at ? ` on ${show(d.at)}` : ""}: ${list(d.records)}.`),
    ...former.slice(0, 2),
    ...(former.length > 2 ? [`${plural(former.length - 2, "more changed fact")} ${former.length === 3 ? "has" : "have"} a source that still shows the former value, listed under Facts followed over the chain.`] : []),
    ...(added.length > 0 ? [`New on the CISA list of exploited vulnerabilities, but not compared in this run: ${list(added)}.`] : []),
    ...(alarm ? [`High alert: ${alarm.what}, in ${alarm.places[0]?.publisher ?? "a source"}${alarm.record ? `, ${alarm.record}` : ""}.${alarms.length > 1 ? ` There ${alarms.length === 2 ? "is 1 more" : `are ${alarms.length - 1} more`}.` : ""}`] : []),
    ...rated.slice(0, 1).map((r) => `${r === apart ? "" : `Rated differently, ${r.record}: `}${r.text}`),
    ...(rated.length > 1 ? [`${plural(rated.length - 1, "more vulnerability", "more vulnerabilities")} ${rated.length === 2 ? "is" : "are"} rated differently too: ${list(rated.slice(1, 4).map((r) => r.record))}${rated.length > 4 ? ` and ${rated.length - 4} more` : ""}.`] : []),
    ...stories.map((s) => s.title),
    ...(small || apart || told || off.length > 0 ? [] : values(top, title)),
    ...(urgent.length === 0 && listed && exploited ? [`CISA lists this vulnerability as exploited${exploited.value.replace(/^Yes, on CISA KEV/, "")}${due ? `, with ${due.value} as due date for US federal agencies` : ""}.`] : []),
    ...(agents.length > 0 ? [`${plural(agents.length, "question")} ${agents.length === 1 ? "is" : "are"} about documented rules for AI agents.`] : []),
    ...counted(finding),
    // An ordinary contact address is no news, so it comes last.
    ...(addresses.length > 0 ? [`${plural(addresses.length, "e-mail address", "e-mail addresses")} found in the sources, listed under Unusual text.`] : []),
  ];

  const uncertain = [
    ...(silent.length > 0 ? ["Why a product is silently missing is not known. The maker can have a reason, and whether anyone missed it is not established."] : []),
    ...(finding.scope.fields.includes("exploited") ? ["Nobody keeps a full list of zero-days. This check starts from what CISA lists as exploited; a vulnerability that is not listed there, or has no CVE number yet, is not in it."] : []),
    ...(finding.final ? [] : ["The check is still running, so this can change."]),
    ...(warnings.length > 0 ? [`${list(warnings.length > 3 ? [...warnings.slice(0, 2).map((w) => w.source), `${warnings.length - 2} other sources`] : warnings.map((w) => w.source))} ${warnings.length === 1 ? "was" : "were"} not fully checked. Something may have been missed there.`] : []),
    ...(delisted.length > 0 ? ["CISA does not say in its list why it took an entry off."] : []),
    ...(waiting.length > 0 ? [`${list(waiting)} ${waiting.length === 1 ? "does" : "do"} not show every change yet. That is still within the usual time.`] : []),
    ...(unread.length > 0 ? [`${list(unread)} ${unread.length === 1 ? "was" : "were"} not read for every withdrawn record, so whether the former value still stands there is not known.`] : []),
    ...(rated.length > 0 ? ["Each source rates on its own scale and with its own reasons, so a different rating is not an error."] : []),
    ...(loss === "candidate" ? ["This may be information loss, but the cause is not established."]
      : loss === "normal_delay" ? ["The copy is within its usual refresh time, so this is not shown to be information loss."]
        : groups.discrepancies.length > 0 ? ["Why the sources differ is not known. They can make their own assessment, or one may not be updated yet."]
          : groups.changes.length > 0 ? ["The source does not say why it changed the record."]
            : groups.equal.length > 0 ? ["Equal values do not confirm each other when one source copies the other."]
              : agents.length > 0 ? ["A changed text does not show whether the product changed, or how an agent behaves."]
                : ["Finding nothing here does not mean that nothing is wrong elsewhere."]),
  ];

  const severity = rated.length > 0 || groups.discrepancies.some((c) => c.field === "severity" || c.field.includes("cvss"));
  const next = [
    ...(gold[0] ? [gold[0].next] : []),
    ...(silent[0]?.follow_up ? [silent[0].follow_up.next] : []),
    ...(urgent.length > 0 ? [`Check whether you use a product that ${list(records)} ${records.length === 1 ? "affects" : "affect"}, and whether the fix is installed.`] : []),
    ...(alarm ? [alarm.next] : []),
    ...(off.length > 0 ? [`Look for a dated statement from CISA before you lower the priority of ${offName}.`] : []),
    ...(former.length > 0 ? ["Check where your own tools and lists take this fact from: a source above still gives the former value."] : []),
    ...(listed && recordName ? [`Check whether you use the affected product${versionsComparisons(finding).length > 0 ? ", and compare your version with the ranges under Affected versions" : ""}.`] : []),
    ...(severity ? ["When you use a severity score, name the source and read its reasons. Do not mix two scores."] : []),
    ...(first ? [`Start with this open question: ${plainQuestion(first.open_question, first.subject)}`] : []),
    ...(warnings.length > 0 ? ["Run the check again later for the sources that did not answer fully."] : []),
    ...(groups.discrepancies.length > 0 && !severity ? ["Open both sources below and compare their version dates before you rely on either value."] : []),
    ...(groups.discrepancies.length === 0 && groups.changes.length > 0 && !onlySmall(groups.changes) && off.length === 0 && !first ? ["Read the changed values below and decide whether your own copy needs the same change."] : []),
  ];
  if (next.length === 0) next.push("Save this result if you want to compare it with a later check.");
  return { headline: title, found, uncertain, next };
}
