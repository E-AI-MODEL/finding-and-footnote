import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RunRecord } from "@/lib/engine/store";

const records = vi.hoisted(() => new Map<string, RunRecord>());
vi.mock("@/lib/engine/store", () => ({
  readRun: (id: string) => Promise.resolve(records.get(id)),
  writeRun: (record: RunRecord) => Promise.resolve(records.set(record.id, record)),
}));

class WorkerDouble extends EventTarget {
  static latest: WorkerDouble;
  postMessage = vi.fn();
  terminate = vi.fn();
  constructor() {
    super();
    WorkerDouble.latest = this;
  }
  reportStart(record: RunRecord) {
    this.dispatchEvent(new MessageEvent("message", { data: {
      kind: "status", id: record.id, finding: null,
      status: JSON.stringify({ ...record.status, state: "running", phase: "preparing",
        phase_label: "Preparing", started_at: new Date().toISOString() }),
    } }));
  }
}

describe("Inquiry browser timers", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.useFakeTimers();
    records.clear();
    vi.stubGlobal("indexedDB", {});
    vi.stubGlobal("Worker", WorkerDouble);
    vi.stubGlobal("crypto", webcrypto);
  });
  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("starts its research clock only after Python reports readiness", async () => {
    const { startRun, getRunStatus } = await import("@/lib/sil.engine");
    const started = await startRun({ data: { question: "", inquiryDays: 3 } });
    if (!started.ok) throw new Error(started.problem);
    const { id } = started.data;
    await vi.advanceTimersByTimeAsync(80_000);
    const record = records.get(id);
    if (!record) throw new Error("Missing queued run");
    WorkerDouble.latest.reportStart(record);
    await vi.advanceTimersByTimeAsync(450_000);
    expect(WorkerDouble.latest.terminate).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(WorkerDouble.latest.terminate).toHaveBeenCalledTimes(1);
    expect(await getRunStatus({ data: { id } })).toMatchObject({ ok: true,
      data: { state: "interrupted", outcome: "timeout", final_available: false } });
  });

  it("times out a worker that never starts without labelling the result final", async () => {
    const { startRun, getRunStatus } = await import("@/lib/sil.engine");
    const started = await startRun({ data: { question: "", inquiryDays: 3 } });
    if (!started.ok) throw new Error(started.problem);
    await vi.advanceTimersByTimeAsync(120_000);
    expect(await getRunStatus({ data: { id: started.data.id } })).toMatchObject({ ok: true,
      data: { state: "interrupted", phase: "queued", outcome: "timeout", final_available: false } });
  });

  it("calls a check of one record that took too long a time limit, not a fault", async () => {
    const { startRun, getRunStatus } = await import("@/lib/sil.engine");
    const pending = startRun({ data: { question: "CVE-2030-12345" } });
    await vi.advanceTimersByTimeAsync(0);
    const scope = { mode: "identifier", identifiers: ["CVE-2030-12345"], keywords: [] };
    WorkerDouble.latest.dispatchEvent(new MessageEvent("message", { data: { kind: "reply", n: 1, ok: true, value: JSON.stringify(scope) } }));
    const started = await pending;
    if (!started.ok) throw new Error(started.problem);
    await vi.advanceTimersByTimeAsync(330_000);
    expect(await getRunStatus({ data: { id: started.data.id } })).toMatchObject({ ok: true, data: { state: "interrupted", outcome: "timeout" } });
  });
});
