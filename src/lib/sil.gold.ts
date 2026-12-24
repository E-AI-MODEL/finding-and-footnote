// Golden nuggets: what stands out once a fact is followed over the whole chain (docs/golden-nugget.md).
// The engine decides (backend/sil_explorer/chain.py and gold.py); this file only puts the outcome in words.
import type { Finding } from "./sil.schema";

export type Gold = NonNullable<Finding["gold"]>[number];
export type Chain = NonNullable<Finding["chains"]>[number];
export type Station = Chain["stations"][number];

export const GOLD_INTRO = "What stands out once a fact is followed over the whole chain, and what no source shows by itself. It rests on dated records and withstood the counter-checks below. Loss or harm would be a separate claim.";
export const CHAIN_INTRO = "Each row is one fact that changed, with every station this run saw. A station that was not seen stays a gap.";
/** The part of the chain no public source shows. */
export const BEYOND = "Matching, decisions, action and verification (N10 to N17): not seen. Public sources do not show what tools, teams or agents did with this.";

const STATE: Record<Station["state"], { text: string; sign: string }> = {
  changed: { text: "Changed here", sign: "Δ" },
  followed: { text: "Followed", sign: "✓" },
  stopped: { text: "Stopped here: still the former value", sign: "✕" },
  third_value: { text: "Shows another value than before or after", sign: "≠" },
  waiting: { text: "Not yet, within the usual time", sign: "…" },
  not_comparable: { text: "Read, but cannot be compared", sign: "≈" },
  not_seen: { text: "Not seen: a gap", sign: "?" },
};
export const stationState = (s: Station): { text: string; sign: string } => STATE[s.state];

const PHENOMENON: Record<Chain["phenomena"][number], string> = {
  propagation: "Propagation: at least one step took the change over.",
  persistence: "Persistence: the former value stayed visible after the change.",
  amplification: "Amplification: one change stopped at more than one place.",
  accumulation: "Accumulation: a step shows a value of its own.",
  recovery: "Recovery: a step held the former value and was corrected.",
  return: "Return: the value went back to what it was before.",
};
export const phenomenonText = (p: Chain["phenomena"][number]): string => PHENOMENON[p];

const KIND: Record<Gold["kind"], string> = { break: "A change that stopped along the way", return: "A value that went back", party: "A party that nobody names" };
export const goldKind = (n: Gold): string => KIND[n.kind];
export const chainOf = (finding: Pick<Finding, "chains">, n: Gold): Chain | undefined => finding.chains?.find((c) => c.id === n.chain);

const STEP: Record<Gold["trail"][number]["step"], string> = { gap: "Gap", seed: "Seed", question: "Asked", blindspot: "Blindspot review", counter_check: "Does anyone know?" };
const STATUS: Record<string, string> = { observed: "answered", no_result: "nothing found", weightless: "a question, without weight as evidence", self_review: "the engine's own review, not an independent one" };

export const stepName = (t: Gold["trail"][number]): string => STEP[t.step];
/** What came of a step. A gap has a type instead of an outcome. */
export const stepStatus = (t: Gold["trail"][number]): string => (t.step === "gap" ? "recorded by the engine" : (STATUS[t.status] ?? t.status.replaceAll("_", " ")));

/** What the run found, also when that is nothing: an empty list is a normal outcome. */
export function goldText(finding: Pick<Finding, "gold" | "chains">): string | null {
  if (!finding.chains || (finding.gold ?? []).length > 0) return null;
  const n = finding.chains.length;
  return `No golden nugget in this run. ${n === 0 ? "No changed fact could be followed over the chain." : `${n === 1 ? "One changed fact was" : `${n} changed facts were`} followed over the chain, and nothing stood out.`} That is a normal outcome.`;
}

function stationLines(c: Chain): string[] {
  return c.stations.map((s) => `- ${s.function} ${s.step}, ${s.publisher}: ${stationState(s).text}. ${s.value}${s.version_at ? ` (${s.version_at.slice(0, 10)})` : ""}${s.url ? `, ${s.url}` : ""}${s.sha256 ? ` (SHA-256 of the captured file: ${s.sha256})` : ""}`);
}

/** The section for a report file. */
export function goldLines(finding: Finding): string[] {
  const chains = finding.chains;
  if (!chains) return [];
  const rest = chains.filter((c) => c.missing !== null);
  return [
    "### Golden nuggets",
    "",
    goldText(finding) ?? GOLD_INTRO,
    "",
    ...(finding.gold ?? []).flatMap((n) => {
      const c = chainOf(finding, n);
      return [
        `#### ${n.title}`, "", `- ${goldKind(n)}.`, `- Why it matters: ${n.why}`, `- Does anyone know? ${n.known}`, `- Another explanation: ${n.otherwise}`, `- Next step: ${n.next}`,
        "", "The chain:", "", ...(c ? [...stationLines(c), ...c.phenomena.map((p) => `- ${phenomenonText(p)}`)] : []), `- ${BEYOND}`,
        "", "How the engine got here:", "", ...n.trail.map((t) => `- ${stepName(t).replace("?", "")}: ${t.text} (${stepStatus(t)}; journal ${t.id})`), "",
      ];
    }),
    ...(rest.length > 0 ? ["### Other facts followed over the chain", "", CHAIN_INTRO, "", ...rest.flatMap((c) => [`#### ${c.title}`, "", ...stationLines(c), `- No golden nugget: ${c.missing ?? ""}`, ""]), BEYOND, ""] : []),
  ];
}
