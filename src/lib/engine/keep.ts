// Which results stay on this device: a search in progress and a result the visitor saved always stay;
// the rest stays for three days, the thirty newest at most.
export const KEEP_MS = 72 * 3600 * 1000;
export const KEEP_RUNS = 30;

export function sortKept<T extends { id: string; created: number }>(
  newest: readonly T[],
  rule: { saved: ReadonlySet<string>; busy: (record: T) => boolean; now: number },
): { kept: T[]; dropped: T[] } {
  const kept: T[] = [];
  const dropped: T[] = [];
  let plain = 0;
  for (const record of newest) {
    if (rule.busy(record) || rule.saved.has(record.id)) kept.push(record);
    else if (plain < KEEP_RUNS && rule.now - record.created < KEEP_MS) {
      kept.push(record);
      plain += 1;
    } else dropped.push(record);
  }
  return { kept, dropped };
}
