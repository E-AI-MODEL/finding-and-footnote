import { readFileSync } from "node:fs";
import { act, renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { runAgentTrace } from "@/lib/sil.engine";
import { agentTraceSchema, traceToMarkdown } from "@/lib/sil.trace";
import { clearTrace, startTrace, useTrace } from "@/lib/sil.trace.store";

vi.mock("@/lib/sil.engine", () => ({ runAgentTrace: vi.fn() }));

const trace = agentTraceSchema.parse(JSON.parse(readFileSync("src/test/fixtures/agent-trace.json", "utf8")));
const request = (page: string) => ({ example: null, log: null, page });

describe("the trace that stays when another page is opened", () => {
  beforeEach(() => { act(clearTrace); });

  it("is still there after the page that started it is gone", async () => {
    vi.mocked(runAgentTrace).mockResolvedValue({ ok: true, trace });
    const page = renderHook(() => useTrace());
    await act(() => startTrace(request("all")));
    page.unmount();
    const again = renderHook(() => useTrace());
    expect(again.result.current.trace?.sha256).toBe(trace.sha256);
    expect(again.result.current.request?.page).toBe("all");
    expect(again.result.current.note).toBeNull();
  });

  it("does not show a late answer over a newer choice", async () => {
    const late: ((answer: { ok: true; trace: typeof trace }) => void)[] = [];
    vi.mocked(runAgentTrace)
      .mockReturnValueOnce(new Promise((resolve) => { late.push(resolve); }))
      .mockResolvedValueOnce({ ok: false, problem: "Second" });
    const page = renderHook(() => useTrace());
    let first = Promise.resolve();
    act(() => { first = startTrace(request("all")); });
    await act(() => startTrace(request("publisher:docs-copilot")));
    await act(async () => { late[0]?.({ ok: true, trace }); await first; });
    expect(page.result.current.trace).toBeNull();
    expect(page.result.current.problem).toBe("Second");
  });

  it("puts the coverage per publisher in the export", () => {
    const row = { id: "publisher:docs-copilot", name: "GitHub Copilot docs", pages: 2, policy: 7, start: 0, control: 1, action: 0, changed_at: "2026-12-18T00:00:00Z" };
    const text = traceToMarkdown(agentTraceSchema.parse({ ...trace, coverage: [row] }));
    expect(text).toContain("| GitHub Copilot docs | 7 | 0 | 1 | 0 | 2026-12-18 |");
  });
});
