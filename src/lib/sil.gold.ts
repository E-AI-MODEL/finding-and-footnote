// Golden nuggets: what stands out once a fact is followed over the whole chain (docs/golden-nugget.md).
// The engine decides (backend/sil_explorer/chain.py and gold.py); this file only puts the outcome in words.
import type { Finding } from "./sil.schema";

export type Gold = NonNullable<Finding["gold"]>[number];
export type Chain = NonNullable<Finding["chains"]>[number];
export type Station = Chain["stations"][number];

export const GOLD_INTRO = "What stands out once a fact is followed over the whole chain, and what no source shows by itself. It rests on dated records and withstood the counter-checks below. Loss or harm would be a separate claim.";
export const CHAIN_INTRO = "Each row is one fact that changed, with every station this run saw. A station that was not seen stays a gap.";
/** The part of the chain no public source shows. */
export const BEYOND = "What a team matched, decided, did and checked on its own systems: not seen. Public sources do not show that.";

const STATE: Record<Station["state"], { text: string; sign: string }> = {
  changed: { text: "Changed here", sign: "Δ" },
  followed: { text: "Followed", sign: "✓" },
  stopped: { text: "Stopped here: still the former value", sign: "✕" },
  third_value: { text: "Shows another value than before or after", sign: "≠" },
  waiting: { text: "Not yet, within the usual time", sign: "…" },
  not_comparable: { text: "Read, but cannot be compared", sign: "≈" },
  not_seen: { text: "Not seen: a gap", sign: "?" },
  names: { text: "Names it", sign: "✓" },
  leaves_out: { text: "Leaves it out", sign: "✕" },
};
export const stationState = (s: Station): { text: string; sign: string } => STATE[s.state];

const PHENOMENON: Record<Chain["phenomena"][number], string> = {
  propagation: "Propagation: at least one step took the change over.",
  persistence: "Persistence: the former value stayed visible after the change.",
  amplification: "Amplification: one change stopped at more than one place.",
  accumulation: "Accumulation: a step shows a value of its own.",
  recovery: "Recovery: a step held the former value and was corrected.",
  return: "Return: the value went back to what it was before.",
  omission: "Omission: it is missing without any change that points at it.",
};
export const phenomenonText = (p: Chain["phenomena"][number]): string => PHENOMENON[p];

const KIND: Record<Gold["kind"], string> = { break: "A change that stopped along the way", return: "A value that went back", party: "A party that nobody names", omission: "Something left out without any change" };
export const goldKind = (n: Gold): string => KIND[n.kind];
export const chainOf = (finding: Pick<Finding, "chains">, n: Gold): Chain | undefined => finding.chains?.find((c) => c.id === n.chain);

/** Silent gaps that are not a nugget; those that are stand with the nuggets. */
export const SILENT_INTRO = "Named in one place and missing in another, without any change that points at it. Comparing versions cannot show this. It is a question, not a mistake that was proven: the maker can have a reason, or use another name.";
export const isSilent = (c: Chain): boolean => c.subject === "products";
/** Who took a vulnerability up: rules and checks with their days. Nothing changed, so it is no changed fact that was followed. */
export const isChange = (c: Chain): boolean => !isSilent(c) && c.subject !== "detection";
export const silentGaps = (finding: Pick<Finding, "chains">): Chain[] => (finding.chains ?? []).filter((c) => isSilent(c) && c.missing !== null);
/** The rows of the chain that hold no nugget. What is silently missing comes first: nothing else points at it. */
export const otherChains = (finding: Pick<Finding, "chains">): Chain[] => [...silentGaps(finding), ...(finding.chains ?? []).filter((c) => c.missing !== null && !isSilent(c))];

const SHORT: readonly (readonly [RegExp, string])[] = [[/Grype/, "Grype data"], [/product list/, "NVD product list"], [/^NVD/, "NVD"], [/^CVE/, "CVE record"], [/KEV/, "CISA's list"], [/^GitHub/, "GitHub"]];
const shortName = (publisher: string) => SHORT.find(([test]) => test.test(publisher))?.[1] ?? publisher;

/** A nugget for somebody in a hurry: a headline, what it means, and at most three stations: where it changed, who followed, who did not. */
export function shortGold(n: Gold, chain: Chain | undefined): { title: string; text: string; records: { name: string; value: string; state: "same" | "differs" }[] } {
  const product = /^The CVE record of \S+ \(([^)]+)\) changed/.exec(n.title)?.[1];
  const at = n.title.indexOf(" It did not reach ");
  const stations = chain?.stations ?? [];
  const pick = [stations.find((s) => s.state === "changed"), stations.find((s) => s.state === "followed"), stations.findLast((s) => s.state === "stopped" || s.state === "leaves_out")];
  const word = { changed: "Changed", followed: "Has it", stopped: "Has the old value", leaves_out: "Leaves it out" };
  const records = pick.flatMap((s) => (s && (s.state === "changed" || s.state === "followed" || s.state === "stopped" || s.state === "leaves_out") ? [{ name: shortName(s.publisher), value: word[s.state], state: s.state === "stopped" || s.state === "leaves_out" ? "differs" as const : "same" as const }] : []));
  if (n.kind !== "break" || at < 0) return { title: goldKind(n), text: n.title, records };
  return { title: `A correction${product ? ` for ${product}` : ` of ${n.record}`} did not reach everyone.`, text: n.title.slice(at + 1), records };
}

const STEP: Record<Gold["trail"][number]["step"], string> = { gap: "Gap", seed: "Seed", question: "Asked", blindspot: "Blindspot review", counter_check: "Does anyone know?" };
const STATUS: Record<string, string> = { observed: "answered", no_result: "nothing found", weightless: "a question, without weight as evidence", self_review: "the engine's own review, not an independent one" };

export const stepName = (t: Gold["trail"][number]): string => STEP[t.step];
/** What came of a step. A gap has a type instead of an outcome. */
export const stepStatus = (t: Gold["trail"][number]): string => (t.step === "gap" ? "recorded by the engine" : (STATUS[t.status] ?? t.status.replaceAll("_", " ")));

/** What the run found, also when that is nothing: an empty list is a normal outcome. */
export function goldText(finding: Pick<Finding, "gold" | "chains">): string | null {
  if (!finding.chains || (finding.gold ?? []).length > 0) return null;
  const n = finding.chains.filter(isChange).length;
  return `No golden nugget in this run. ${n === 0 ? "No changed fact could be followed over the chain." : `${n === 1 ? "One changed fact was" : `${n} changed facts were`} followed over the chain, and none met the conditions of a golden nugget.`} That is a normal outcome.${silentGaps(finding).length > 0 ? ` ${silentGaps(finding).length === 1 ? "One silent gap stands" : `${silentGaps(finding).length} silent gaps stand`} in the chain below.` : ""}`;
}

export type ChainContext = Pick<Finding, "chains" | "chains_omitted"> & Partial<Pick<Finding, "comparisons" | "nuggets">>;

/** A later copy can only be compared with the last revision. Earlier values stay dated observations. */
export function revisionLines(finding: ChainContext, c: Chain): string[] {
  if (c.comparison_ids.length < 2) return [];
  const byId = new Map(finding.comparisons?.map((row) => [row.id, row]));
  return c.comparison_ids.flatMap((id) => {
    const row = byId.get(id);
    if (!row) return [];
    const [a, b] = row.panels;
    if (!a || !b) return [];
    return [`${b.effective_at ?? "Undated"} · ${a.value} → ${b.value} (${id})`];
  });
}

/** Only an exact record in the same finding connects rows. No causal inference or raw source text. */
export function relatedLines(finding: ChainContext, c: Chain): string[] {
  const other = (finding.chains ?? []).filter((row) => row.id !== c.id && row.record === c.record);
  const unusual = finding.nuggets?.filter((n) => n.places.some((p) => p.record === c.record)).length ?? 0;
  return [...other.map((row) => row.title), ...(unusual ? [`Unusual text in source files (${unusual})`] : [])];
}

function stationLines(c: Chain, finding: Finding): string[] {
  const revisions = revisionLines(finding, c);
  const related = relatedLines(finding, c);
  return [
    ...(revisions.length ? ["- Source history. Copies are compared against the latest change.", ...revisions.map((s) => "  - " + s)] : []),
    ...(related.length ? [`- Also recorded for ${c.record} in this run`, ...related.map((s) => "  - " + s)] : []),
    ...c.stations.map((s) => `- ${s.function} ${s.step}, ${s.publisher}: ${stationState(s).text}. ${s.value}${s.version_at ? ` (${s.version_at.slice(0, 10)})` : ""}${s.url ? `, ${s.url}` : ""}${s.sha256 ? ` (SHA-256 of the captured file: ${s.sha256})` : ""}`),
  ];
}

const trailLine = (t: Gold["trail"][number]): string => `- ${stepName(t).replace("?", "")}: ${t.text} (${stepStatus(t)}; journal ${t.id})`;

/** The section for a report file. */
export function goldLines(finding: Finding): string[] {
  const chains = finding.chains;
  if (!chains) return [];
  const rest = otherChains(finding);
  const silent = silentGaps(finding);
  return [
    "### Golden nuggets",
    "",
    goldText(finding) ?? GOLD_INTRO,
    ...(finding.chains_omitted ? [`The display limit left out ${finding.chains_omitted} further chains.`] : []),
    "",
    ...(finding.gold ?? []).flatMap((n) => {
      const c = chainOf(finding, n);
      return [
        `#### ${n.title}`, "", `- ${goldKind(n)}.`, `- Why it matters: ${n.why}`, `- Does anyone know? ${n.known}`, `- Another explanation: ${n.otherwise}`, `- Next step: ${n.next}`,
        "", "The chain:", "", ...(c ? [...stationLines(c, finding), ...c.phenomena.map((p) => `- ${phenomenonText(p)}`)] : []), `- ${BEYOND}`,
        "", "How the engine got here:", "", ...n.trail.map(trailLine), "",
      ];
    }),
    ...(rest.length > 0 ? ["### Other facts followed over the chain", "", ...(rest.length > silent.length ? [CHAIN_INTRO, ""] : []), ...(silent.length > 0 ? [SILENT_INTRO, ""] : []), ...rest.flatMap((c) => [
      `#### ${isSilent(c) ? "Silently missing: " : ""}${c.title}`, "", ...stationLines(c, finding), ...(isSilent(c) ? [`- ${phenomenonText("omission")}`] : []),
      ...(c.follow_up ? [`- Still open: ${c.follow_up.question}`, `- Next step: ${c.follow_up.next}`] : []), `- No golden nugget: ${c.missing ?? ""}`,
      ...(c.follow_up && c.follow_up.trail.length > 0 ? ["", "How the engine got here:", "", ...c.follow_up.trail.map(trailLine)] : []), ""]), BEYOND, ""] : []),
  ];
}
