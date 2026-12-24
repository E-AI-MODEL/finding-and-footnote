// Golden nuggets: what the run learned by following a gap, beyond what any source shows by itself (docs/golden-nugget.md).
// The engine decides (backend/sil_explorer/gold.py); this file only puts the outcome in words.
import type { Finding } from "./sil.schema";

export type Gold = NonNullable<Finding["gold"]>[number];

export const GOLD_INTRO = "What this run learned by following a gap in the information chain, beyond what any source shows by itself. It rests on dated records and withstood the counter-checks below. Loss or harm would be a separate claim.";

const SIDE: Record<Gold["sides"][number]["role"], string> = { moved: "Moved on", stayed: "Stayed behind", first: "Appeared here first", later: "Appeared here later" };
export const sideName = (s: Gold["sides"][number]): string => SIDE[s.role];
/** What the discovery does to the gap it came from. */
export const goldKind = (n: Gold): string => (n.shape === "other_party" ? "Clarifies a gap: an overlooked relationship" : "Exposes a gap: records that no longer agree");

const STEP: Record<Gold["trail"][number]["step"], string> = { gap: "Gap", seed: "Seed", question: "Asked", blindspot: "Blindspot review", counter_check: "Does anyone know?" };
const STATUS: Record<string, string> = { observed: "answered", no_result: "nothing found", weightless: "a question, without weight as evidence", self_review: "the engine's own review, not an independent one" };

export const stepName = (t: Gold["trail"][number]): string => STEP[t.step];
/** What came of a step. A gap has a type instead of an outcome. */
export const stepStatus = (t: Gold["trail"][number]): string => (t.step === "gap" ? "recorded by the engine" : (STATUS[t.status] ?? t.status.replaceAll("_", " ")));

/** What the run found, also when that is nothing: an empty list is a normal outcome. */
export function goldText(finding: Pick<Finding, "gold" | "gold_scan">): string | null {
  const scan = finding.gold_scan;
  if (!scan) return null;
  if (scan.found > 0) return null;
  if (scan.leads === 0) return "No golden nugget in this run. No gap led to a discovery beyond what the sources show themselves. That is a normal outcome.";
  return `No golden nugget in this run. ${scan.leads === 1 ? "One gap came close; it misses" : `${scan.leads} gaps came close; each misses`} at least one condition.`;
}

/** The section for a report file. */
export function goldLines(finding: Finding): string[] {
  const none = goldText(finding);
  const near = finding.gold_scan?.near ?? [];
  if (!finding.gold_scan) return [];
  return [
    "### Golden nuggets",
    "",
    none ?? GOLD_INTRO,
    "",
    ...(finding.gold ?? []).flatMap((n) => [
      `#### ${n.title}`,
      "",
      `- ${goldKind(n)}.`,
      `- The gap: ${n.gap}`,
      `- Why it matters: ${n.why}`,
      `- Does anyone know? ${n.known}`,
      `- Another explanation: ${n.otherwise}`,
      `- Next step: ${n.next}`,
      ...n.sides.map((s) => `- ${sideName(s)}: ${s.publisher}, ${s.record}: ${s.value}${s.version_at ? ` (version of ${s.version_at.slice(0, 10)})` : ""}, ${s.url} (SHA-256 of the captured file: ${s.sha256})`),
      ...n.trail.map((t) => `- ${stepName(t).replace("?", "")}: ${t.text} (${stepStatus(t)}; journal ${t.id})`),
      "",
    ]),
    ...(near.length > 0 ? ["Gaps that miss a condition:", "", ...near.map((n) => `- ${n.title} ${n.missing}`), ""] : []),
  ];
}
