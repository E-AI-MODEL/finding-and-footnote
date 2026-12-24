// Golden nuggets: gaps that no single source tells about itself, followed through the engine to the end.
// The engine decides (backend/sil_explorer/gold.py); this file only puts the outcome in words.
import type { Finding } from "./sil.schema";

export type Gold = NonNullable<Finding["gold"]>[number];

export const GOLD_INTRO = "A gap between dated records that none of them mentions. The engine followed it from gap to seed to counter-check and found nobody who names it in public GitHub issues. A candidate, not a conclusion.";

const STEP: Record<Gold["trail"][number]["step"], string> = { gap: "Gap", seed: "Seed", question: "Asked", counter_check: "Does anyone know?" };
const STATUS: Record<string, string> = { observed: "answered", no_result: "nothing found", weightless: "a question, without weight as evidence" };

export const stepName = (t: Gold["trail"][number]): string => STEP[t.step];
/** What came of a step. A gap has a type instead of an outcome. */
export const stepStatus = (t: Gold["trail"][number]): string => (t.step === "gap" ? "recorded by the engine" : (STATUS[t.status] ?? t.status.replaceAll("_", " ")));

/** What the run found, also when that is nothing: an empty list is a normal outcome. */
export function goldText(finding: Pick<Finding, "gold" | "gold_scan">): string | null {
  const scan = finding.gold_scan;
  if (!scan) return null;
  if (scan.found > 0) return null;
  if (scan.leads === 0) return "No golden nugget in this run. No record was found that stayed behind while its source moved on. That is a normal outcome.";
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
      `- The gap: ${n.gap}`,
      `- Why it matters: ${n.why}`,
      `- Does anyone know? ${n.known}`,
      `- Another explanation: ${n.otherwise}`,
      `- Next step: ${n.next}`,
      ...n.sides.map((s) => `- ${s.role === "moved" ? "Moved on" : "Stayed behind"}: ${s.publisher}, ${s.record}: ${s.value}${s.version_at ? ` (version of ${s.version_at.slice(0, 10)})` : ""}, ${s.url} (SHA-256 of the captured file: ${s.sha256})`),
      ...n.trail.map((t) => `- ${stepName(t).replace("?", "")}: ${t.text} (${stepStatus(t)}; journal ${t.id})`),
      "",
    ]),
    ...(near.length > 0 ? ["Gaps that miss a condition:", "", ...near.map((n) => `- ${n.title} ${n.missing}`), ""] : []),
  ];
}
