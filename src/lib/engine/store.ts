// Results stay on this device (IndexedDB) for three days, like the hosted service kept them.
// Only the interpreted scope, the status and the validated finding are kept; never the question a visitor typed.
// A deeper search also keeps the result it started from and the lead it followed (a search the app built itself).
import { z } from "zod";
import { findingSchema, originSchema, reportEngineSchema, statusSchema } from "../sil.schema";

export const recordSchema = z.object({
  id: z.string(),
  created: z.number(),
  status: statusSchema,
  finding: findingSchema.nullable(),
  parent_id: z.string().regex(/^[0-9a-f]{32}$/).optional(),
  lead: z.string().max(120).optional(),
  origin: originSchema.optional(),
  // Opened from a shared report file: shown as it was written, never researched on this device.
  imported: z.boolean().optional(),
  report_engine: reportEngineSchema.nullable().optional(),
});
export type RunRecord = z.infer<typeof recordSchema>;

/** True when this browser keeps nothing, such as with all site data blocked. Results then last until the page closes. */
export function storageOff(): boolean {
  try {
    return typeof indexedDB === "undefined";
  } catch {
    return true;
  }
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("sil-explorer", 1);
    request.addEventListener("upgradeneeded", () => {
      request.result.createObjectStore("runs", { keyPath: "id" });
      request.result.createObjectStore("kv");
    });
    request.addEventListener("success", () => resolve(request.result));
    request.addEventListener("error", () => reject(request.error ?? new Error("storage not available")));
  });
}

async function inStore<T>(store: "runs" | "kv", mode: IDBTransactionMode, work: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = db.transaction(store, mode);
      const request = work(transaction.objectStore(store));
      transaction.addEventListener("complete", () => resolve(request.result));
      transaction.addEventListener("abort", () => reject(transaction.error ?? new Error("storage aborted")));
      request.addEventListener("error", () => reject(request.error ?? new Error("storage failed")));
    });
  } finally {
    db.close();
  }
}

export async function readRun(id: string): Promise<RunRecord | null> {
  const value: unknown = await inStore("runs", "readonly", (s) => s.get(id));
  const parsed = recordSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

export async function readRuns(): Promise<RunRecord[]> {
  const values: unknown[] = await inStore("runs", "readonly", (s) => s.getAll());
  return values.flatMap((value) => {
    const parsed = recordSchema.safeParse(value);
    return parsed.success ? [parsed.data] : [];
  });
}

export async function writeRun(record: RunRecord): Promise<void> {
  await inStore("runs", "readwrite", (s) => s.put(record));
}

export async function removeRun(id: string): Promise<void> {
  await inStore("runs", "readwrite", (s) => s.delete(id));
}

export async function readValue(key: string): Promise<unknown> {
  return inStore<unknown>("kv", "readonly", (s) => s.get(key));
}

export async function writeValue(key: string, value: unknown): Promise<void> {
  await inStore("kv", "readwrite", (s) => s.put(value, key));
}
