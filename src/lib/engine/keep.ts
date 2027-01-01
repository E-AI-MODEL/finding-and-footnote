// Which results stay on this device: a search in progress and a result the visitor saved always stay;
// the rest stays for three days, the thirty newest at most. A result that a kept follow-up began from stays with it, so the way back works.
export const KEEP_MS = 72 * 3600 * 1000;
export const KEEP_RUNS = 30;

export function sortKept<T extends { id: string; created: number; parent_id?: string | undefined }>(
  newest: readonly T[],
  rule: { saved: ReadonlySet<string>; busy: (record: T) => boolean; now: number },
): { kept: T[]; dropped: T[] } {
  const keep = new Set<string>();
  let plain = 0;
  for (const record of newest) {
    if (rule.busy(record) || rule.saved.has(record.id)) keep.add(record.id);
    else if (plain < KEEP_RUNS && rule.now - record.created < KEEP_MS) {
      keep.add(record.id);
      plain += 1;
    }
  }
  const byId = new Map(newest.map((record) => [record.id, record]));
  // A set also visits what is added while it is read, so this walks the whole way back.
  for (const id of keep) {
    const parent = byId.get(id)?.parent_id;
    if (parent && byId.has(parent)) keep.add(parent);
  }
  return { kept: newest.filter((record) => keep.has(record.id)), dropped: newest.filter((record) => !keep.has(record.id)) };
}
