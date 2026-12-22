import type { Comparison } from "./sil.schema";

const DAY = 86_400_000;

/**
 * How many whole days an earlier value was still visible after the source had changed it, up to the moment it was read.
 * A minimum: the change can be older than the version it was read from. Null when a date is missing or the text is newer than the change.
 */
export function staleDays(c: Comparison): number | null {
  if (c.kind !== "mention" || c.result !== "earlier_value_shown") return null;
  const [source, copy] = [c.panels[0], c.panels.at(-1)];
  if (!source?.effective_at || !copy?.effective_at || source === copy) return null;
  const changed = Date.parse(source.effective_at), written = Date.parse(copy.effective_at), read = Date.parse(copy.observed_at ?? "");
  if (!(written < changed && changed <= read)) return null;
  return Math.floor((read - changed) / DAY);
}

/** The same as a sentence, or null when there is less than a day to tell. */
export function staleText(c: Comparison): string | null {
  const days = staleDays(c);
  return days === null || days < 1 ? null : `The old value was still there at least ${days} ${days === 1 ? "day" : "days"} after the source changed it.`;
}
