// Which searches a chain of deeper searches already did, so the same one is not offered twice.
import { scopeQuery } from "../sil.format";
import type { RunRecord } from "./store";

type Member = Pick<RunRecord, "id" | "parent_id" | "lead"> & { status: Pick<RunRecord["status"], "state" | "scope"> };

const GAVE_UP = new Set(["failed", "cancelled", "interrupted"]);
const MAX_HOPS = 40;

/** Every search done from the same first result as `id`. A search that was stopped or broke off does not count. */
export function exploredQueries(records: readonly Member[], id: string): string[] {
  const byId = new Map(records.map((record) => [record.id, record]));
  const rootOf = (start: string): string => {
    let at = start;
    for (let hop = 0; hop < MAX_HOPS; hop += 1) {
      const parent = byId.get(at)?.parent_id;
      if (!parent) return at;
      at = parent;
    }
    return at;
  };
  const root = rootOf(id);
  const done = new Set<string>();
  for (const record of records) {
    if (rootOf(record.id) !== root || GAVE_UP.has(record.status.state)) continue;
    done.add(scopeQuery(record.status.scope));
    if (record.lead) done.add(record.lead);
  }
  done.delete("");
  return [...done];
}
