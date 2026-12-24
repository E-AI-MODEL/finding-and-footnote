// Questions that travelled along from an earlier Discovery, in words. The engine decides (backend/sil_explorer/carried.py).
import type { Finding } from "./sil.schema";

export type Carried = NonNullable<Finding["carried"]>;
export type CarriedRow = Carried["asked"][number];

export const CARRIED_INTRO = "Questions an earlier Discovery left open. They have no weight as evidence; they only decide where to look again. A source that was read is not yet an answer.";
const OUTCOME: Record<CarriedRow["outcome"], string> = {
  read: "The source was read",
  nothing: "Looked, and found nothing there",
  not_reached: "Not reached; the question stays open",
};
export const outcomeText = (row: CarriedRow): string => (row.found ? "A possible origin came up" : OUTCOME[row.outcome]);

const many = (n: number, one: string, more: string) => `${n} ${n === 1 ? one : more}`;

/** One sentence for the whole: how many came along, how many were asked, how many wait. */
export function carriedText(c: Carried): string {
  if (!c.readable) return "The questions of the earlier Discovery could not be read, so this run started without them.";
  if (c.total === 0) return "The earlier Discovery left no question open.";
  const rest = [c.waiting > 0 ? `${many(c.waiting, "waits", "wait")} for a new sign of their subject` : "", c.no_step > 0 ? `${many(c.no_step, "has", "have")} no source that could answer` : "", c.expired > 0 ? `${many(c.expired, "expired", "expired")} after three runs without one` : ""].filter(Boolean);
  return `${many(c.total, "question", "questions")} came along and ${many(c.asked.length, "was", "were")} asked again.${rest.length > 0 ? ` ${rest.join("; ")}.` : ""}`;
}

/** The section for a report file. */
export function carriedLines(finding: Finding): string[] {
  const c = finding.carried;
  if (!c) return [];
  return ["### Asked again from an earlier Discovery", "", CARRIED_INTRO, "", carriedText(c), "",
    ...c.asked.flatMap((row) => [`- ${row.record ? `${row.record}: ` : ""}${row.question}`, ...(row.step ? [`  - Looked at: ${row.step}`] : []), `  - ${outcomeText(row)}.${row.found ? ` ${row.found}${row.url ? ` ${row.url}` : ""}` : ""}`]), ""];
}
