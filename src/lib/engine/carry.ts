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
const openSchema = z.object({ open: z.array(z.string()) });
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

/** The gaps whose question can still ask something. */
export function openGaps(kept: Kept): string[] {
  try {
    const raw: unknown = JSON.parse(kept.state);
    const parsed = openSchema.safeParse(raw);
    return parsed.success ? parsed.data.open : [];
  } catch {
    return [];
  }
}
