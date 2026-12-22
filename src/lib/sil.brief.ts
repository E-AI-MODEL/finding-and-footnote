// The first screen of a result: what was found, what is uncertain, what someone can do. The page and the Markdown
// report both show this same text. It is put together from the checked finding by fixed rules; no model writes it.
import { formatMoment } from "./sil.format";
import { sourceWarnings } from "./sil.labels";
import type { Comparison, Finding } from "./sil.schema";
import { fieldLabel, groupComparisons, keyFacts, publisherName, versionsComparisons, whitespaceOnly } from "./sil.summary";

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
  const field = lowerFirst(fieldLabel(top.field, top.field_label));
  if (top.kind === "revision") return `${a ? publisherName(a.publisher) : "A source"} changed the ${field} of ${top.record}.`;
  if ((top.kind !== "plain" && top.kind !== "lineage") || !a || !b) return sentence;
  return `${publisherName(a.publisher)} and ${publisherName(b.publisher)} show ${top.result === "equal" ? "the same" : "a different"} ${field} for ${top.record}.`;
}

/** The two values behind the headline, when the headline does not hold them itself. */
function values(top: Comparison | null, title: string): string[] {
  if (!top) return [];
  const differs = cvssDifference(top);
  if (differs) return [differs];
  const { a, b } = sides(top);
  if (!a || !b || top.result === "equal" || a.value.length > 120 || b.value.length > 120 || (title.includes(a.value) && title.includes(b.value))) return [];
  const names = top.kind === "revision" ? ["Earlier", "Later"] : [publisherName(a.publisher), publisherName(b.publisher)];
  return [`${names[0] ?? ""}: ${show(a.value)}. ${names[1] ?? ""}: ${show(b.value)}.`];
}

const LINKS = new Set(["references", "references_count"]);

const onlySmall = (changes: readonly Comparison[]) => changes.every((c) => LINKS.has(c.field) || whitespaceOnly(c));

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

/** The three short lists of the first screen. Two or three lines each, the most telling first. */
export function brief(finding: Finding): Brief {
  const top = lead(finding);
  const title = headline(finding, top);
  const facts = new Map(keyFacts(finding).map((f) => [f.key, f]));
  const exploited = facts.get("exploited");
  const due = facts.get("due");
  const listed = exploited?.value.startsWith("Yes") ?? false;
  const gone = finding.comparisons.find((c) => c.kind === "revision" && c.field === "listed" && c.panels.at(-1)?.value === "false");
  const warnings = finding.final ? sourceWarnings(finding) : [];
  const groups = groupComparisons(finding.comparisons);
  const questions = finding.inquiry?.inquiries ?? [];
  const agents = questions.filter((q) => q.origin.startsWith("agent_"));
  const nuggets = finding.nuggets ?? [];
  // A list of possible explanations is no starting point for someone who opens the result.
  const first = questions.find((q) => q.origin !== "blindspot" && q.origin !== "claim_evidence" && !q.origin.startsWith("nugget_"));
  const loss = finding.conclusion?.loss;
  const recordName = finding.scope.identifiers.length === 1 ? finding.scope.identifiers[0] : undefined;

  const nugget = nuggets[0];
  const found = [
    ...(nugget ? [`Golden nugget: ${nugget.what}, in ${nugget.places[0]?.publisher ?? "a source"}${nugget.record ? `, ${nugget.record}` : ""}.${nuggets.length > 1 ? ` There ${nuggets.length === 2 ? "is 1 more" : `are ${nuggets.length - 1} more`}.` : ""}`] : []),
    ...values(top, title),
    ...(listed && exploited ? [`CISA lists this vulnerability as exploited${exploited.value.replace(/^Yes, on CISA KEV/, "")}${due ? `, with ${due.value} as due date for US federal agencies` : ""}.`] : []),
    ...(agents.length > 0 ? [`${plural(agents.length, "question")} ${agents.length === 1 ? "is" : "are"} about documented rules for AI agents.`] : []),
    ...counted(finding),
  ].slice(0, 3);

  const uncertain = [
    ...(finding.final ? [] : ["The check is still running, so this can change."]),
    ...(warnings.length > 0 ? [`${list(warnings.length > 3 ? [...warnings.slice(0, 2).map((w) => w.source), `${warnings.length - 2} other sources`] : warnings.map((w) => w.source))} ${warnings.length === 1 ? "was" : "were"} not fully checked. Something may have been missed there.`] : []),
    ...(loss === "candidate" ? ["This may be information loss, but the cause is not established."]
      : loss === "normal_delay" ? ["The copy is within its usual refresh time, so this is not shown to be information loss."]
        : groups.discrepancies.length > 0 ? ["Why the sources differ is not known. They can make their own assessment, or one may not be updated yet."]
          : groups.changes.length > 0 ? ["The source does not say why it changed the record."]
            : groups.equal.length > 0 ? ["Equal values do not confirm each other when one source copies the other."]
              : agents.length > 0 ? ["A changed text does not show whether the product changed, or how an agent behaves."]
                : ["Finding nothing here does not mean that nothing is wrong elsewhere."]),
  ].slice(0, 2);

  const severity = groups.discrepancies.some((c) => c.field === "severity" || c.field.includes("cvss"));
  const next = [
    ...(nugget ? [nugget.next] : []),
    ...(gone ? [`Look for a dated statement from CISA before you lower the priority of ${gone.record}.`] : []),
    ...(listed && recordName ? [`Check whether you use the affected product${versionsComparisons(finding).length > 0 ? ", and compare your version with the ranges under Affected versions" : ""}.`] : []),
    ...(severity ? ["When you use a severity score, name the source and read its reasons. Do not mix two scores."] : []),
    ...(first ? [`Start with this open question: ${first.open_question}`] : []),
    ...(warnings.length > 0 ? ["Run the check again later for the sources that did not answer fully."] : []),
    ...(groups.discrepancies.length > 0 && !severity ? ["Open both sources below and compare their version dates before you rely on either value."] : []),
    ...(groups.discrepancies.length === 0 && groups.changes.length > 0 && !onlySmall(groups.changes) && !first ? ["Read the changed values below and decide whether your own copy needs the same change."] : []),
  ].slice(0, 2);
  if (next.length === 0) next.push("Save this result if you want to compare it with a later check.");
  return { headline: title, found, uncertain, next };
}
