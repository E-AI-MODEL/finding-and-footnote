import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { RunRecord } from "@/lib/engine/store";
import { carriedText, outcomeText } from "@/lib/sil.carried";
import { ask, passagesOf } from "@/lib/sil.ask";
import { findingForAssistant } from "@/lib/sil.handoff";
import { findingToMarkdown, findingToExport, readReportBundle } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";

const store = vi.hoisted(() => ({ runs: new Map<string, RunRecord>(), kv: new Map<string, unknown>() }));
vi.mock("@/lib/engine/store", () => ({
  readRun: (id: string) => Promise.resolve(store.runs.get(id)),
  readRuns: () => Promise.resolve([...store.runs.values()]),
  writeRun: (record: RunRecord) => Promise.resolve(store.runs.set(record.id, record)),
  readValue: (key: string) => Promise.resolve(store.kv.get(key)),
  writeValue: (key: string, value: unknown) => Promise.resolve(store.kv.set(key, value)),
}));

const finding = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/carried.json", "utf8")));
const OPEN = [{ gap: "gap:1", question: "One?", also: ["gap:1b"] }, { gap: "gap:2", question: "Two?", also: [] }];
const STATE = JSON.stringify({ carry: JSON.stringify({ run_id: "r", entries: [{ origin_gap: "gap:1" }, { origin_gap: "gap:1b" }, { origin_gap: "gap:2" }] }), open: OPEN });
const JOURNAL = new Uint8Array([1, 2, 3]);

const runMessage = z.object({ kind: z.literal("run"), earlier: z.object({ state: z.string(), journal: z.unknown(), only: z.string() }).optional() });
const asking = z.object({ n: z.number() });

class WorkerDouble extends EventTarget {
  static latest: WorkerDouble;
  postMessage = vi.fn();
  terminate = vi.fn();
  constructor() {
    super();
    WorkerDouble.latest = this;
  }
  say(data: unknown) {
    this.dispatchEvent(new MessageEvent("message", { data }));
  }
  runs() {
    return this.postMessage.mock.calls.flatMap(([message]: unknown[]) => {
      const parsed = runMessage.safeParse(message);
      return parsed.success ? [parsed.data] : [];
    });
  }
}

async function discover(outcome: "finished" | "damaged" | "failed") {
  const engine = await import("@/lib/sil.engine");
  const started = await engine.startRun({ data: { question: "", inquiryDays: 3 } });
  if (!started.ok) throw new Error(started.problem);
  const { id } = started.data;
  const record = store.runs.get(id);
  if (!record?.finding && !record) throw new Error("no run");
  const worker = WorkerDouble.latest;
  if (outcome !== "failed") worker.say({ kind: "carry", id, state: STATE, journal: JOURNAL });
  const final = { ...record.status, state: outcome === "failed" ? "failed" : "finished", partial_available: true, final_available: outcome !== "failed", outcome: outcome === "failed" ? "backend_error" : "completed", started_at: record.status.created_at };
  const inquiry = finding.inquiry && { ...finding.inquiry, run_id: id };
  const own = { ...finding, run_id: id, inquiry };
  worker.say({ kind: "status", id, status: JSON.stringify(final), finding: outcome === "failed" ? null : JSON.stringify(outcome === "damaged" ? { ...own, extra: 1 } : own) });
  worker.say({ kind: "ended", id });
  await new Promise((resolve) => setTimeout(resolve, 20));
  return { engine, worker, id };
}

describe("questions that travel along", () => {
  beforeEach(() => {
    vi.resetModules();
    store.runs.clear();
    store.kv.clear();
    vi.stubGlobal("indexedDB", {});
    vi.stubGlobal("Worker", WorkerDouble);
    vi.stubGlobal("crypto", webcrypto);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("keeps them after a checked result and hands them to the next Discovery", async () => {
    const { engine, worker, id } = await discover("finished");
    expect(worker.runs()[0]?.earlier).toBeUndefined();
    expect(store.kv.get("carry:v1")).toMatchObject({ run_id: id, state: STATE });
    expect((await engine.waitingQuestions())?.questions).toEqual(OPEN);
    await engine.startRun({ data: { question: "", inquiryDays: 3 } });
    expect(worker.runs()[1]?.earlier).toEqual({ state: STATE, journal: JOURNAL, only: "" });
  });

  it.each(["damaged", "failed"] as const)("keeps the older questions when a run is %s", async (outcome) => {
    store.kv.set("carry:v1", { run_id: "a".repeat(32), observed_at: "2030-01-01T00:00:00Z", state: STATE, journal: JOURNAL });
    await discover(outcome);
    expect(store.kv.get("carry:v1")).toMatchObject({ run_id: "a".repeat(32) });
  });

  it.each([["refuted", ["gap:2"]], ["confirmed", ["gap:2"]], ["deferred", ["gap:1", "gap:2"]]] as const)("leaves out a question that a review calls %s", async (status, left) => {
    const { engine, worker } = await discover("finished");
    const item = finding.inquiry?.inquiries[0];
    store.kv.set("inquiry-log:v1", { findings: [], entries: [{ item: { ...item, open_question: "One?" }, run_id: "r", first_seen: "", last_seen: "",
      history: [{ status, at: "", note: "seen", evidence_run: null }] }] });
    expect((await engine.waitingQuestions())?.questions.map((q) => q.gap)).toEqual(left);
    await engine.startRun({ data: { question: "", inquiryDays: 3 } });
    const { carry } = z.object({ carry: z.string() }).parse(JSON.parse(worker.runs()[1]?.earlier?.state ?? "{}"));
    expect(["gap:1", "gap:2"].filter((gap) => carry.includes(`"${gap}"`))).toEqual(left);
    expect(carry.includes("gap:1b")).toBe(left.length === 2);
  });

  it("starts without them on request, and with damaged storage", async () => {
    const { engine, worker } = await discover("finished");
    await engine.forgetQuestions();
    expect(await engine.waitingQuestions()).toBeNull();
    await engine.startRun({ data: { question: "", inquiryDays: 3 } });
    expect(worker.runs()[1]?.earlier).toBeUndefined();
    store.kv.set("carry:v1", { run_id: "x", state: 4 });
    expect(await engine.waitingQuestions()).toBeNull();
  });

  it("gives a trace only the question it was started from, and an ordinary search none", async () => {
    const { engine, worker } = await discover("finished");
    const trace = async (gap?: string) => {
      const pending = engine.startRun({ data: { question: "CVE-2030-12345", ...(gap ? { gap } : {}) } });
      const { n } = asking.parse(worker.postMessage.mock.lastCall?.[0]);
      worker.say({ kind: "reply", n, ok: true, value: JSON.stringify({ mode: "identifier", identifiers: ["CVE-2030-12345"], keywords: [] }) });
      const started = await pending;
      if (!started.ok) throw new Error(started.problem);
      worker.say({ kind: "ended", id: started.data.id });
      return worker.runs().at(-1)?.earlier?.only;
    };
    expect(await trace("gap:2")).toBe("gap:2");
    expect(await trace("gap:unknown")).toBeUndefined();
    expect(await trace()).toBeUndefined();
  });
});

describe("what became of them, in words", () => {
  const c = finding.carried;
  if (!c) throw new Error("fixture without carried questions");
  const [row] = c.asked;
  if (!row) throw new Error("fixture without an asked question");

  it("never calls a source that was read an answer", () => {
    expect(outcomeText({ ...row, found: null, outcome: "read" })).toBe("The source was read");
    expect(outcomeText(row)).toBe("A possible origin came up");
    expect(carriedText(c)).toContain(`${c.total} questions came along`);
    expect(carriedText({ ...c, readable: false })).toContain("could not be read");
    expect(carriedText({ ...c, total: 1, asked: [row], waiting: 0, no_step: 0, expired: 0 })).toBe("1 question came along and 1 was asked again.");
  });

  it("is found from the Evidence Vault and explained to an AI assistant", () => {
    const hits = ask("gained the same reference before the advisory did", passagesOf(finding, finding.run_id)).hits;
    expect(hits.some((h) => h.kind === "Question asked again")).toBe(true);
    expect(findingForAssistant(finding)).toContain('"Asked again" lists questions of an earlier Discovery');
  });

  it("stands in both exports, and a changed file is refused", () => {
    expect(findingToMarkdown(finding)).toContain("### Asked again from an earlier Discovery");
    const file = JSON.stringify(findingToExport(finding));
    expect(readReportBundle(file)?.finding.carried).toEqual(c);
    const total = `"total":${c.total}`;
    expect(file).toContain(total);
    expect(readReportBundle(file.replace(total, `"total":${c.total + 1}`))).toBeNull();
  });
});
