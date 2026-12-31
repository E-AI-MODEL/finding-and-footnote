// The open questions of the last Discovery, kept on this device for the next one: the two files the engine itself asks for.
// They hold public records and the engine's questions, never what a visitor typed. A Signal Trace keeps nothing here.
import { z } from "zod";
import { readValue, writeValue } from "./store";

const KEY = "carry:v1";
const keptSchema = z.object({
  run_id: z.string().regex(/^[0-9a-f]{32}$/),
  observed_at: z.string(),
  state: z.string(),
  journal: z.custom<Uint8Array>((value) => ArrayBuffer.isView(value) && value.byteLength > 0),
});
const openSchema = z.object({ carry: z.string(), open: z.array(z.object({ gap: z.string(), question: z.string(), also: z.array(z.string()) })) });
const subjectSchema = z.object({ records: z.array(z.string()), cve: z.string().nullish() });
const filesSchema = z.looseObject({ entries: z.array(z.looseObject({ origin_gap: z.string().optional() })) });
export type Waiting = z.infer<typeof openSchema>["open"][number];
export type Kept = z.infer<typeof keptSchema>;

export async function readCarry(): Promise<Kept | null> {
  try {
    const parsed = keptSchema.safeParse(await readValue(KEY));
    return parsed.success ? parsed.data : null;
  } catch {
    return null; // no storage, or damaged: the run starts without earlier questions
  }
}

export async function writeCarry(kept: Kept): Promise<void> {
  await writeValue(KEY, kept);
}

/** Removes the questions from this device. The results they came from stay. */
export async function forgetCarry(): Promise<void> {
  await writeValue(KEY, null);
}

/** The questions that can still ask something. */
export function openQuestions(kept: Kept): Waiting[] {
  try {
    const raw: unknown = JSON.parse(kept.state);
    const parsed = openSchema.safeParse(raw);
    return parsed.success ? parsed.data.open : [];
  } catch {
    return [];
  }
}

/** The same files without the questions a reviewer already answered. The journal itself is never changed. */
export function without(kept: Kept, answered: ReadonlySet<string>): Kept {
  const gaps = new Set(openQuestions(kept).filter((q) => answered.has(q.question)).flatMap((q) => [q.gap, ...q.also]));
  if (gaps.size === 0) return kept;
  const state = openSchema.parse(JSON.parse(kept.state));
  const files = filesSchema.parse(JSON.parse(state.carry));
  const carry = JSON.stringify({ ...files, entries: files.entries.filter((e) => !gaps.has(e.origin_gap ?? "")) });
  return { ...kept, state: JSON.stringify({ carry, open: state.open.filter((q) => !gaps.has(q.gap)) }) };
}

/** Narrow a local copy to open questions for one exact CVE. Discovery alone may replace the saved files. */
export function forRecord(kept: Kept | null, record: string): Kept | null {
  if (!kept || !/^CVE-\d{4}-\d{4,}$/.test(record)) return null;
  try {
    const state = openSchema.parse(JSON.parse(kept.state));
    const files = filesSchema.parse(JSON.parse(state.carry));
    const open = new Set(state.open.flatMap((q) => [q.gap, ...q.also]));
    const entries = files.entries.filter((entry) => {
      const q = subjectSchema.safeParse(entry["inquiry"]);
      return open.has(entry.origin_gap ?? "") && q.success && q.data.cve === record &&
        q.data.records.length === 1 && q.data.records[0] === record;
    });
    if (!entries.length) return null;
    const gaps = new Set(entries.map((entry) => entry.origin_gap));
    const carry = JSON.stringify({ ...files, entries, reported: {} });
    return { ...kept, state: JSON.stringify({ carry, open: state.open.filter((q) => gaps.has(q.gap)) }) };
  } catch {
    return null;
  }
}
