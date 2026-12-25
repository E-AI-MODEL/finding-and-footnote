import { z } from "zod";
import { readValue, writeValue } from "./engine/store";
import { findingSchema, inquiryItemSchema, type Finding } from "./sil.schema";
import { verifyAuditDigest } from "./sil.report";

export const reviewStatusSchema = z.enum(["open", "unconfirmed", "confirmed", "refuted", "deferred", "answered"]);
/** What a person can choose. "Answered" is only given by a fixed rule on recorded values. */
export const reviewChoices = reviewStatusSchema.options.filter((s) => s !== "answered");
export type InquiryStatus = z.infer<typeof reviewStatusSchema>;
const eventSchema = z.strictObject({ status: reviewStatusSchema, at: z.string(), note: z.string().max(2000), evidence_run: z.string().nullable() });
const entrySchema = z.strictObject({ item: inquiryItemSchema, run_id: z.string(), first_seen: z.string(), last_seen: z.string(), history: z.array(eventSchema) });
const logSchema = z.strictObject({ entries: z.array(entrySchema), findings: z.array(findingSchema) });
export type InquiryLog = z.infer<typeof logSchema>;
export type InquiryEntry = z.infer<typeof entrySchema>;
export const emptyInquiryLog: InquiryLog = { entries: [], findings: [] };
const KEY = "inquiry-log:v1";
let writeQueue: Promise<unknown> = Promise.resolve();

export async function readInquiryLog(): Promise<InquiryLog> {
  const raw = await readValue(KEY);
  return raw === undefined ? emptyInquiryLog : logSchema.parse(raw);
}

export function mergeInquiry(log: InquiryLog, finding: Finding): InquiryLog {
  if (!finding.inquiry || log.findings.some(f => f.run_id === finding.run_id)) return log;
  const entries = new Map(log.entries.map(e => [e.item.id, e]));
  for (const item of finding.inquiry.inquiries) {
    const old = entries.get(item.id);
    // Same hypothesis and basis never replaces its review history. A changed basis has a new ID.
    entries.set(item.id, old ? { ...old, last_seen: finding.observed_at } : {
      item, run_id: finding.run_id, first_seen: finding.observed_at, last_seen: finding.observed_at,
      history: [item.status === "answered" ? { status: "answered", at: finding.observed_at, note: item.answer ?? "Answered from recorded values by a fixed rule", evidence_run: finding.run_id }
        : { status: "open", at: finding.observed_at, note: "Native inquiry recorded", evidence_run: null }],
    });
  }
  return { entries: [...entries.values()], findings: [...log.findings, finding] };
}

function transaction(action: (log: InquiryLog) => Promise<InquiryLog>): Promise<unknown> {
  const next = writeQueue.catch(() => undefined).then(async () => {
    const log = await action(await readInquiryLog());
    return writeValue(KEY, logSchema.parse(log));
  });
  writeQueue = next;
  return next;
}

export async function rememberInquiryFinding(finding: Finding): Promise<void> {
  if (!finding.inquiry || !finding.final || !await verifyAuditDigest(finding)) throw new Error("Unverified inquiry report");
  await transaction(async log => mergeInquiry(log, finding));
}

export function inquiryStatus(entry: InquiryEntry): InquiryStatus {
  return entry.history.at(-1)?.status ?? "open";
}

function normalizeInquiryText(value: string) {
  return value.normalize("NFKC").trim().replace(/\s+/gu, " ").toLowerCase();
}

/** Local text match only. A matching card is not evidence that an agent acted. */
export function matchesInquiryAgent(item: InquiryEntry["item"], query: string): boolean {
  const name = normalizeInquiryText(query);
  if (!name) return true;
  return [item.subject ?? "", item.open_question, item.hypothesis, item.next_step]
    .some((value) => normalizeInquiryText(value).includes(name));
}

export async function reviewInquiry(id: string, status: InquiryStatus, note: string, evidence?: Finding): Promise<void> {
  if (!note.trim() || note.length > 2000) throw new Error("A review note is required");
  await transaction(async log => {
    const entry = log.entries.find(e => e.item.id === id);
    if (!entry) throw new Error("Unknown inquiry");
    if (status === "confirmed" || status === "refuted") {
      if (!entry.item.subject || !evidence || evidence.run_id === entry.run_id || !evidence.final ||
          evidence.integrity?.verification.state !== "verified" || !evidence.evidence.some(e => e.record === entry.item.subject) ||
          !await verifyAuditDigest(evidence)) throw new Error("A separate, verified investigation of the same subject is required");
    }
    const updated = { ...entry, history: [...entry.history, { status, at: new Date().toISOString(), note: note.trim(), evidence_run: evidence?.run_id ?? null }] };
    return { entries: log.entries.map(e => e.item.id === id ? updated : e), findings: evidence && !log.findings.some(f => f.run_id === evidence.run_id) ? [...log.findings, evidence] : log.findings };
  });
}
