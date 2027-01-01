// The app's only way to research: the real NGBSE engine, running in this browser (see engine/engine.worker.ts).
// Every status and finding is checked against the strict schema before it is kept or shown.
import { DISCOVERY_WINDOWS, type DiscoveryDays } from "./sil.format";
import { afterAwake } from "./engine/awake";
import { z } from "zod";
import { inquiryStatus, readInquiryLog, rememberInquiryFinding } from "./sil.inquiry";
import { forRecord, forgetCarry, openQuestions, readCarry, without, writeCarry, type Kept, type Waiting } from "./engine/carry";
import { manifest } from "./engine/manifest";
import { exploredQueries } from "./engine/chain";
import { sortKept } from "./engine/keep";
import { holdRun, letRunGo, runsInTabs } from "./engine/locks";
import type { FromWorker, ToWorker } from "./engine/protocol";
import { storageOff, readRun, readRuns, readValue, removeRun, writeRun, writeValue, type RunRecord } from "./engine/store";
import { traceReplySchema, type AgentTrace, type TraceRequest } from "./sil.trace";
import { findingSchema, historySchema, statusSchema, type BackendProblem, type Finding, type Origin, type History, type Reply, type RunResult, type RunStatus, type ReportEngine } from "./sil.schema";

const RUN_LIMIT_MS = 330_000;
const INQUIRY_STARTUP_LIMIT_MS = 120_000;
const INQUIRY_COMPLETION_LIMIT_MS = 480_000;
const STALE_MS = 90_000;      // only where the browser cannot tell whether another tab still runs it
const START_MS = 3000;        // the room a new run has to make itself known to other tabs

const fromWorker = z.union([
  z.object({ kind: z.literal("reply"), n: z.number(), ok: z.literal(true), value: z.string() }),
  z.object({ kind: z.literal("reply"), n: z.number(), ok: z.literal(false), reason: z.enum(["rejected", "failed"]) }),
  z.object({ kind: z.literal("status"), id: z.string(), status: z.string(), finding: z.string().nullable() }),
  z.object({ kind: z.literal("carry"), id: z.string(), state: z.string(), journal: z.custom<Uint8Array>((v) => ArrayBuffer.isView(v)) }),
  z.object({ kind: z.literal("ended"), id: z.string() }),
  z.object({ kind: z.literal("note"), n: z.number(), text: z.string().max(300) }),
  z.object({ kind: z.literal("down") }),
]);
const scopeSchema = z.object({
  mode: z.string(),
  identifiers: z.array(z.string()),
  focus_labels: z.array(z.string()).default([]),
  keywords: z.array(z.string()),
  focus: z.array(z.string()).default([]),
  publisher_labels: z.array(z.string()).default([]),
  directed: z.boolean().default(false),
  window_days: z.number().int().nullable().default(null),
  window_hours: z.number().int().nullish(),
});
type Scope = z.infer<typeof scopeSchema>;

function publicScope(scope: Scope) {
  return {
    mode: scope.mode.slice(0, 12),
    identifiers: scope.identifiers.slice(0, 3).map((v) => v.slice(0, 40)),
    focus: scope.focus_labels.slice(0, 5).map((v) => v.slice(0, 40)),
    keywords: scope.keywords.slice(0, 3).map((v) => v.slice(0, 40)),
    fields: scope.focus.slice(0, 5).map((v) => v.slice(0, 20)),
    publishers: scope.publisher_labels.slice(0, 15).map((v) => v.slice(0, 40)),
    directed: scope.directed,
    window_days: scope.window_days,
    ...(scope.window_hours ? { window_hours: scope.window_hours } : {}),
  };
}

type Answer = Extract<FromWorker, { kind: "reply" }>;
type Engine = { worker: Worker; waiting: Map<number, (answer: Answer) => void>; notes: Map<number, (text: string) => void> };

let engine: Engine | null = null;
let active: { id: string; cancelTimer: () => void; waitingForInquiryStart: boolean } | null = null;
let counter = 0;
/** What waits for the running search to end, such as an Agent Trace. */
const queue = new Set<() => void>();
const live = new Map<string, RunRecord>();
/** Open questions of a run that is about to end. Kept only once its final result has passed every check. */
let handed: { id: string; state: string; journal: Uint8Array } | null = null;

function fail(problem: BackendProblem): { ok: false; problem: BackendProblem } {
  return { ok: false, problem };
}

function supported(): boolean {
  return typeof window !== "undefined" && typeof Worker !== "undefined";
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function save(record: RunRecord) {
  live.set(record.id, record);
  void writeRun(record).catch((error: unknown) => console.error("Result not saved on this device", error));
}

function ended(record: RunRecord, state: "failed" | "cancelled" | "interrupted", timedOut = false): RunRecord {
  return {
    ...record,
    status: {
      ...record.status,
      state,
      cancel_requested: false,
      updated_at: new Date().toISOString(),
      final_available: false,
      outcome: timedOut ? "timeout" : state === "cancelled" ? "cancelled" : "backend_error",
    },
  };
}

function release(id: string) {
  if (active?.id !== id) return;
  active.cancelTimer();
  active = null;
  letRunGo(id);
  for (const resolve of queue) resolve();
  queue.clear();
}

function onMessage(source: Engine, data: unknown) {
  const parsed = fromWorker.safeParse(data);
  if (!parsed.success) return;
  const message = parsed.data;
  if (message.kind === "down") {
    source.worker.terminate();
    crashed(source);      // the next attempt gets a new worker
    return;
  }
  if (message.kind === "reply") {
    source.waiting.get(message.n)?.(message);
    source.waiting.delete(message.n);
    return;
  }
  if (message.kind === "note") {
    source.notes.get(message.n)?.(message.text);
    return;
  }
  if (source !== engine || active?.id !== message.id) return;
  const record = live.get(message.id);
  if (!record) return;
  if (message.kind === "carry") {
    handed = message;
    return;
  }
  if (message.kind === "ended") {
    release(message.id);
    if (record.status.state === "queued" || record.status.state === "running") save(ended(record, "failed"));
    return;
  }
  const status = statusSchema.safeParse(parseJson(message.status));
  if (!status.success) {
    console.error("Engine status outside the contract", status.error.issues.slice(0, 3));
    return;
  }
  if (status.data.id !== message.id) return;
  if (active.waitingForInquiryStart && status.data.state === "running" && status.data.started_at) {
    active.cancelTimer();
    active.waitingForInquiryStart = false;
    active.cancelTimer = afterAwake(() => stop(message.id, "interrupted", true), INQUIRY_COMPLETION_LIMIT_MS);
  }
  let finding = record.finding;
  if (message.finding !== null) {
    const checked = findingSchema.safeParse(parseJson(message.finding));
    if (checked.success) finding = checked.data;
    else {
      // A finding that does not fit the strict schema is never shown.
      console.error("Engine finding outside the contract", checked.error.issues.slice(0, 3));
      if (status.data.final_available) {
        save(ended({ ...record, status: status.data }, "failed"));
        return;
      }
    }
  }
  // The list shows the number of comparisons the result itself holds, not the engine's running count.
  const progress = finding ? { ...status.data.progress, comparisons: finding.comparisons.length } : status.data.progress;
  save({ ...record, status: { ...status.data, progress, partial_available: status.data.partial_available && finding !== null }, finding });
  if (finding?.inquiry && status.data.final_available && handed?.id === record.id) {
    const kept: Kept = { run_id: record.id, observed_at: finding.observed_at, state: handed.state, journal: handed.journal };
    handed = null;
    void writeCarry(kept).catch((error: unknown) => console.error("Open questions not kept for the next Discovery", error));
  }
  if (finding?.inquiry && status.data.final_available) void rememberInquiryFinding(finding).then(() => setSaved({data: {id: record.id, on: true}})).catch(error => console.error("Inquiry log could not be saved", error));
}

function crashed(source: Engine) {
  for (const resolve of source.waiting.values()) resolve({ kind: "reply", n: 0, ok: false, reason: "failed" });
  source.waiting.clear();
  if (engine !== source) return;
  engine = null;
  const record = active ? live.get(active.id) : undefined;
  if (active) release(active.id);
  if (record) save(ended(record, "failed"));
}

function boot(): Engine {
  const worker = new Worker(new URL("./engine/engine.worker.ts", import.meta.url), { type: "module" });
  const created: Engine = { worker, waiting: new Map(), notes: new Map() };
  worker.addEventListener("message", (event: MessageEvent<unknown>) => onMessage(created, event.data));
  worker.addEventListener("error", () => crashed(created));
  return created;
}

function send(target: Engine, message: ToWorker) {
  // The second argument is the (empty) list of transferred objects: a worker has no target origin.
  target.worker.postMessage(message, []);
}

/**
 * Waits until no search runs. The engine works on one thing at a time, and a second engine next to it can be too much
 * for a phone: the browser then closes the page, and with it the search.
 */
async function idle(waiting?: () => void): Promise<void> {
  if (!active) return;
  waiting?.();
  await new Promise<void>((resolve) => { queue.add(resolve); });
  return idle(waiting);
}

function ask(target: Engine, build: (n: number) => ToWorker, limitMs: number, note?: (text: string) => void): Promise<Answer> {
  return new Promise((resolve) => {
    counter += 1;
    const n = counter;
    const timer = window.setTimeout(() => {
      target.waiting.delete(n);
      target.notes.delete(n);
      resolve({ kind: "reply", n, ok: false, reason: "failed" });
    }, limitMs);
    target.waiting.set(n, (answer) => {
      window.clearTimeout(timer);
      target.notes.delete(n);
      resolve(answer);
    });
    if (note) target.notes.set(n, note);
    send(target, build(n));
  });
}

function stop(id: string, state: "cancelled" | "interrupted", timedOut = false) {
  if (active?.id !== id) return;
  // The engine works without pausing, so the only way to stop it is to end its worker.
  engine?.worker.terminate();
  for (const resolve of engine?.waiting.values() ?? []) resolve({ kind: "reply", n: 0, ok: false, reason: "failed" });
  engine = null;
  release(id);
  const record = live.get(id);
  if (record) save(ended(record, state, timedOut));
}

/** A run that says it is busy but is not running on this page was cut off (the page was closed or reloaded). */
function settle(record: RunRecord, tabs: ReadonlySet<string> | null): RunRecord {
  const busy = record.status.state === "queued" || record.status.state === "running";
  if (!busy || active?.id === record.id) return record;
  const last = Date.parse(record.status.updated_at ?? record.status.created_at);
  if (tabs) {
    if (tabs.has(record.id) || Date.now() - record.created < START_MS) return record;
  } else if (Number.isFinite(last) && Date.now() - last < STALE_MS) return record;
  const closed = ended(record, "interrupted");
  save(closed);
  return closed;
}

async function find(id: string): Promise<RunRecord | null> {
  const record = live.get(id) ?? (await readRun(id).catch(() => null));
  return record ? settle(record, await runsInTabs()) : null;
}

/** Starts loading the engine so the first search does not have to wait for it. */
export function warmEngine() {
  if (supported()) engine ??= boot();
}

/** What waits for the next Discovery, without the questions that a review confirmed or refuted. */
async function travelling(): Promise<Kept | null> {
  const kept = await readCarry();
  if (!kept) return null;
  try {
    const log = await readInquiryLog();
    return without(kept, new Set(log.entries.filter((e) => ["confirmed", "refuted"].includes(inquiryStatus(e))).map((e) => e.item.open_question)));
  } catch {
    return kept; // the reviews cannot be read: every question goes along
  }
}

/** The questions that wait for the next Discovery, and since when. Null when there are none. */
export async function waitingQuestions(): Promise<{ since: string; questions: Waiting[] } | null> {
  const kept = supported() ? await travelling() : null;
  const questions = kept ? openQuestions(kept) : [];
  return kept && questions.length > 0 ? { since: kept.observed_at, questions } : null;
}

/** Lets the next Discovery start without earlier questions. */
export async function forgetQuestions(): Promise<void> {
  if (supported()) await forgetCarry();
}

/** `gap` hands one open question of an earlier Discovery to a trace; a Discovery takes them all along. */
export async function startRun({ data }: { data: { question: string; parentId?: string; inquiryDays?: DiscoveryDays; gap?: string; origin?: Origin; nuggets?: { cve: string | null } } }): Promise<Reply<{ id: string; state: "queued" }>> {
  if (!supported()) return fail("backend_unavailable");
  if (active) return fail("busy");
  if (data.inquiryDays !== undefined && !DISCOVERY_WINDOWS.includes(data.inquiryDays)) return fail("rejected");
  if (data.parentId && !/^[0-9a-f]{32}$/.test(data.parentId)) return fail("not_found");
  engine ??= boot();
  const target = engine;
  const bare = { focus: [], focus_labels: [], keywords: [], package: null, publishers: [], publisher_labels: [], directed: false, not_examined: [] };
  if (data.nuggets?.cve && !/^CVE-\d{4}-\d{4,}$/.test(data.nuggets.cve)) return fail("rejected");
  const answer = data.nuggets ? { ok: true, value: JSON.stringify({ ...bare, mode: "nuggets", identifiers: data.nuggets.cve ? [data.nuggets.cve] : [], window_days: 3 }) } as const : data.inquiryDays === undefined
    ? await ask(target, (n) => ({ kind: "scope", n, question: data.question }), 120_000)
    : { ok: true, value: JSON.stringify({mode: "inquiry", identifiers: [], focus: [], focus_labels: [], keywords: [], package: null, publishers: [], publisher_labels: [], directed: false, ...(data.inquiryDays < 1 ? { window_days: 1, window_hours: data.inquiryDays * 24 } : { window_days: data.inquiryDays }), not_examined: []}) } as const;
  if (!answer.ok) return fail("reason" in answer && answer.reason === "rejected" ? "rejected" : "backend_unavailable");
  const scope = scopeSchema.safeParse(parseJson(answer.value));
  if (!scope.success || engine !== target) return fail("backend_unavailable");
  const [record] = scope.data.identifiers;
  const single = record && scope.data.identifiers.length === 1 &&
    (data.nuggets?.cve === record || (!data.nuggets && data.question.trim().toUpperCase() === record));
  const kept = data.inquiryDays !== undefined || data.gap ? await travelling() : single ? forRecord(await travelling(), record) : null;
  const earlier = kept && (data.gap === undefined || openQuestions(kept).some((q) => q.gap === data.gap)) ? { state: kept.state, journal: kept.journal, only: data.gap ?? "" } : undefined;
  if (engine !== target) return fail("backend_unavailable");
  if (active) return fail("busy");
  const id = crypto.randomUUID().replaceAll("-", "");
  const created = new Date().toISOString();
  const status = statusSchema.safeParse({
    id,
    state: "queued",
    phase: "queued",
    phase_label: "Queued",
    cancel_requested: false,
    started_at: null,
    updated_at: created,
    created_at: created,
    scope: publicScope(scope.data),
    progress: { requests: 0, round: 0, records: 0, comparisons: 0 },
    partial_available: false,
    final_available: false,
    outcome: null,
  });
  if (!status.success) return fail("invalid_response");
  const parent = data.parentId ?? data.origin?.run;
  save({ id, created: Date.now(), status: status.data, finding: null, ...(parent ? { parent_id: parent, lead: data.question.slice(0, 120) } : {}), ...(data.origin ? { origin: data.origin } : {}) });
  const isInquiry = data.inquiryDays !== undefined;
  active = { id, waitingForInquiryStart: isInquiry, cancelTimer: afterAwake(
    () => stop(id, "interrupted", true), isInquiry ? INQUIRY_STARTUP_LIMIT_MS : RUN_LIMIT_MS,
  ) };
  holdRun(id, () => active?.id === id);
  send(target, { kind: "run", id, scope: answer.value, created, ...(earlier ? { earlier } : {}) });
  return { ok: true, data: { id, state: "queued" } };
}

/** How the engine understands a text, without starting anything: shown before a search begins. Null when it cannot tell. */
export async function previewScope({ data }: { data: { question: string } }): Promise<RunStatus["scope"] | null> {
  if (!supported() || data.question.trim().length < 2) return null;
  engine ??= boot();
  const answer = await ask(engine, (n) => ({ kind: "scope", n, question: data.question }), 120_000);
  if (!answer.ok) return null;
  const scope = scopeSchema.safeParse(parseJson(answer.value));
  return scope.success ? publicScope(scope.data) : null;
}

/** Keeps a finding that was opened from a report file, read-only: no source is asked anything. */
export async function importFinding({ data }: { data: { finding: Finding; engine?: ReportEngine | null } }): Promise<Reply<{ id: string }>> {
  if (!supported()) return fail("backend_unavailable");
  const { finding } = data;
  const id = crypto.randomUUID().replaceAll("-", "");
  const now = new Date().toISOString();
  const status = statusSchema.safeParse({
    id,
    state: "finished",
    phase: "checking",
    phase_label: "Opened from a file",
    cancel_requested: false,
    started_at: null,
    updated_at: now,
    created_at: now,
    scope: {
      mode: finding.scope.mode,
      identifiers: finding.scope.identifiers,
      focus: finding.scope.focus,
      keywords: finding.scope.keywords,
      fields: finding.scope.fields,
      publishers: finding.scope.publishers,
      directed: finding.scope.directed,
      window_days: finding.scope.window_days,
      ...(finding.scope.window_hours ? { window_hours: finding.scope.window_hours } : {}),
    },
    progress: { requests: 0, round: 0, records: finding.scope.examined_records.length, comparisons: finding.comparisons.length },
    partial_available: !finding.final,
    final_available: finding.final,
    outcome: finding.outcome === "in_progress" ? "cancelled" : finding.outcome,
  });
  if (!status.success) return fail("invalid_response");
  const record: RunRecord = { id, created: Date.now(), status: status.data, finding, imported: true, report_engine: data.engine ?? null };
  try {
    await writeRun(record);
  } catch {
    if (!storageOff()) return fail("backend_unavailable");
  }
  live.set(id, record);
  return { ok: true, data: { id } };
}

const savedSchema = z.array(z.string());

async function savedIds(): Promise<string[]> {
  const parsed = savedSchema.safeParse(await readValue("saved").catch(() => null));
  return parsed.success ? parsed.data : [];
}

/** Whether the visitor chose to keep this result longer than three days. */
export async function isSaved({ data }: { data: { id: string } }): Promise<boolean> {
  if (!supported()) return false;
  return (await savedIds()).includes(data.id);
}

/** Saves or releases a result; answers whether it is saved afterwards. */
export async function setSaved({ data }: { data: { id: string; on: boolean } }): Promise<boolean> {
  if (!supported()) return false;
  const before = await savedIds();
  const after = before.filter((id) => id !== data.id);
  if (data.on) after.push(data.id);
  try {
    await writeValue("saved", after);
    return data.on;
  } catch {
    return before.includes(data.id);
  }
}

export async function listRuns(): Promise<Reply<{ runs: RunStatus[]; saved: string[] }>> {
  if (!supported()) return fail("backend_unavailable");
  let stored: RunRecord[];
  try {
    stored = await readRuns();
  } catch {
    if (!storageOff()) return fail("backend_unavailable");
    stored = [];
  }
  const merged = new Map(stored.map((record) => [record.id, record]));
  for (const [id, record] of live) merged.set(id, record);
  const newest = [...merged.values()].toSorted((a, b) => b.created - a.created);
  const saved = await savedIds();
  const { kept, dropped } = sortKept(newest, {
    saved: new Set(saved),
    busy: (record) => record.status.state === "queued" || record.status.state === "running",
    now: Date.now(),
  });
  for (const record of dropped) {
    live.delete(record.id);
    void removeRun(record.id).catch(() => undefined);
  }
  const tabs = await runsInTabs();
  return { ok: true, data: { runs: kept.map((record) => ({ ...settle(record, tabs).status, ...(record.imported ? { imported: true as const } : {}), ...(record.origin ? { origin: record.origin } : {}) })), saved } };
}

export async function getRunStatus({ data }: { data: { id: string } }): Promise<Reply<RunStatus>> {
  if (!supported()) return fail("backend_unavailable");
  const record = await find(data.id);
  return record ? { ok: true, data: record.status } : fail("not_found");
}

/** Every finished check of Nuggets that this device made and still holds, the newest first. */
export async function newsHistory(): Promise<Finding[]> {
  if (!supported()) return [];
  return (await readRuns().catch((): RunRecord[] => [])).toSorted((a, b) => b.created - a.created).flatMap(({ finding, imported }) => (!imported && finding?.final && finding.scope.mode === "nuggets" ? [finding] : []));
}

/** Golden nuggets and silent gaps in earlier results on this device, with the first date: each is measured against what was seen before. */
export async function goldHistory(before: string): Promise<Record<string, string>> {
  if (!supported()) return {};
  const first: Record<string, string> = {};
  for (const { finding, imported } of await readRuns().catch((): RunRecord[] => [])) {
    if (imported || !finding || finding.observed_at >= before) continue;
    for (const n of [...(finding.gold ?? []), ...(finding.chains ?? []).filter((c) => c.subject === "products")]) if (!first[n.id] || finding.observed_at < (first[n.id] ?? "")) first[n.id] = finding.observed_at;
  }
  return first;
}

/** The result this deeper search started from, and every search already done from the same first result. */
export async function getRunChain({ data }: { data: { id: string } }): Promise<{ parent: string | null; explored: string[]; imported: boolean; origin?: Origin | undefined; report_engine?: ReportEngine | null | undefined }> {
  if (!supported()) return { parent: null, explored: [], imported: false };
  const stored = await readRuns().catch((): RunRecord[] => []);
  const merged = new Map(stored.map((record) => [record.id, record]));
  for (const [id, record] of live) merged.set(id, record);
  const tabs = await runsInTabs();
  const all = [...merged.values()].map((record) => settle(record, tabs));
  const own = merged.get(data.id);
  return { parent: own?.parent_id ?? null, explored: exploredQueries(all, data.id), imported: own?.imported === true, origin: own?.origin, report_engine: own?.imported ? own.report_engine ?? null : undefined };
}

export async function getRunResult({ data }: { data: { id: string } }): Promise<Reply<RunResult>> {
  if (!supported()) return fail("backend_unavailable");
  const record = await find(data.id);
  if (!record) return fail("not_found");
  const finding = record.status.partial_available || record.status.final_available ? record.finding : null;
  return { ok: true, data: { id: record.id, available: finding !== null, final: Boolean(finding?.final), finding } };
}

export async function cancelRun({ data }: { data: { id: string } }): Promise<Reply<RunStatus>> {
  if (!supported()) return fail("backend_unavailable");
  stop(data.id, "cancelled");
  const record = await find(data.id);
  return record ? { ok: true, data: record.status } : fail("not_found");
}

/**
 * One Agent Trace, made by the engine in this browser. The log is not stored and not sent anywhere;
 * only the public page that was chosen is requested.
 */
export async function runAgentTrace(request: TraceRequest, note?: (text: string) => void): Promise<{ ok: true; trace: AgentTrace } | { ok: false; problem: string }> {
  const failed = { ok: false as const, problem: "The trace could not be made. Try again in a moment." };
  if (!supported()) return failed;
  await idle(() => note?.("A search is running. The trace starts when it is done"));
  engine ??= boot();
  const answer = await ask(engine, (n) => ({ kind: "trace", n, request: JSON.stringify(request) }), 300_000, note);
  if (!answer.ok) return failed;
  const parsed = traceReplySchema.safeParse(parseJson(answer.value));
  if (!parsed.success) {
    console.error("Agent Trace outside the contract", parsed.error.issues.slice(0, 3).map((issue) => issue.path.join(".")));
    return failed;
  }
  return parsed.data;
}

/** Dossier 4.1, checked against its release manifest by the engine. The checked result is kept on this device. */
export async function getHistory(): Promise<Reply<History>> {
  if (!supported()) return fail("backend_unavailable");
  const key = `history:${manifest.commit}`;
  const kept = historySchema.safeParse(await readValue(key).catch(() => null));
  if (kept.success) return { ok: true, data: kept.data };
  await idle();
  engine ??= boot();
  const answer = await ask(engine, (n) => ({ kind: "history", n }), 240_000);
  if (!answer.ok) return fail("backend_unavailable");
  const parsed = historySchema.safeParse(parseJson(answer.value));
  if (!parsed.success) {
    console.error("Engine history outside the contract", parsed.error.issues.slice(0, 3));
    return fail("invalid_response");
  }
  void writeValue(key, parsed.data).catch(() => undefined);
  return { ok: true, data: parsed.data };
}
