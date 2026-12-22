// Questions of the same kind stand together, so a reader sees the reason and the next step once. Nothing is left out.
import type { InquiryItem } from "./sil.schema";

/** Same kind: the same reason, next step and status. Only the record or the sentence in the question differs. */
const kindOf = (q: InquiryItem): string => [q.origin, q.hypothesis, q.next_step, q.evidence_status_now, q.chain_positions.join()].join("|");

export function groupBy<T>(items: readonly T[], key: (item: T) => string): T[][] {
  const groups = new Map<string, T[]>();
  for (const item of items) groups.set(key(item), [...(groups.get(key(item)) ?? []), item]);
  return [...groups.values()];
}

export const sameKind = <T>(items: readonly T[], question: (item: T) => InquiryItem): T[][] => groupBy(items, (item) => kindOf(question(item)));

const REASON: Record<string, string> = { budget_deferred: "no room left in this run", history_cap: "the limit for reading older versions was reached" };

/** Every research task that was not done, once, with the reason and how often it came up. */
export function deferredTasks(tasks: readonly { subject: string; reason: string }[]): string[] {
  return groupBy(tasks, (t) => `${t.subject}|${t.reason}`).map((same) => `${same[0]?.subject ?? ""}: ${REASON[same[0]?.reason ?? ""] ?? same[0]?.reason ?? ""}${same.length > 1 ? ` (planned ${same.length} times)` : ""}`);
}
