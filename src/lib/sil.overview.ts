// What stands in the log of Discovery: the questions of the last run apart from those of earlier runs. Nothing is closed or left out here.
import type { InquiryEntry, InquiryLog } from "./sil.inquiry";

/** The run whose questions count as current: the last one on this device that asked questions. */
export const lastRun = (board: Pick<InquiryLog, "findings">) => board.findings.filter((f) => f.inquiry).toSorted((a, b) => b.observed_at.localeCompare(a.observed_at))[0];

/** A question that the last run asked again is current, however old it is. */
export function splitByRun(entries: readonly InquiryEntry[], board: Pick<InquiryLog, "findings">): { latest: InquiryEntry[]; earlier: InquiryEntry[] } {
  const ids = new Set(lastRun(board)?.inquiry?.inquiries.map((q) => q.id));
  return { latest: entries.filter((e) => ids.has(e.item.id)), earlier: entries.filter((e) => !ids.has(e.item.id)) };
}

function perKind(entries: readonly InquiryEntry[]): Record<string, number> {
  const counts = new Map<string, number>();
  for (const e of entries) counts.set(e.item.origin, (counts.get(e.item.origin) ?? 0) + 1);
  return Object.fromEntries([...counts].toSorted((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])));
}

const now = (e: InquiryEntry) => e.history.at(-1)?.status ?? "open";

/** The first thing in the export of all runs, so that a reader does not count hundreds of old questions as today's. */
export function inquiryOverview(board: InquiryLog) {
  const { latest, earlier } = splitByRun(board.entries, board);
  return {
    latest_run: lastRun(board)?.run_id ?? null,
    from_latest_run: { questions: latest.length, by_kind: perKind(latest) },
    from_earlier_runs: { questions: earlier.length, by_kind: perKind(earlier) },
    answered: board.entries.filter((e) => now(e) === "answered").length,
    reviewed: board.entries.filter((e) => now(e) !== "answered" && e.history.length > 1).length,
    open: board.entries.filter((e) => now(e) === "open").length,
  };
}
