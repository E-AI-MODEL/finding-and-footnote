// What broke when Project SIL was attacked on 1 January 2027. One test per rule.
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { holdRun, letRunGo, runsInTabs } from "@/lib/engine/locks";
import { storageOff } from "@/lib/engine/store";
import { findIdentifiers } from "@/lib/sil.format";
import { endedText } from "@/lib/sil.labels";
import { lastNews } from "@/lib/sil.latest";
import { statusSchema } from "@/lib/sil.schema";
import { linkText } from "@/lib/sil.search";
import { cveId } from "@/lib/sil.trace";

const run = (id: string, more: object = {}) => statusSchema.parse({
  id: id.repeat(32), state: "finished", phase: "checking", phase_label: "x", cancel_requested: false, started_at: null, updated_at: null, created_at: "2027-01-01T00:00:00Z",
  scope: { mode: "nuggets", identifiers: [], focus: [], keywords: [] }, progress: { requests: 0, round: 0, records: 0, comparisons: 0 },
  partial_available: false, final_available: true, outcome: "completed", ...more,
});

afterEach(() => vi.unstubAllGlobals());

describe("what broke once", () => {
  it("reads a CVE number with every kind of dash", () => {
    for (const typed of ["CVE\u20112021\u201144228", "CVE\u20132021\u201344228", "CVE\u22122021\u221244228", "CVE202144228", "\uff23\uff36\uff25\uff0d\uff12\uff10\uff12\uff11\uff0d\uff14\uff14\uff12\uff12\uff18"]) expect(findIdentifiers(typed).used, typed).toEqual(["CVE-2021-44228"]);
    expect(cveId("CVE\u20112021\u201144228")).toBe("CVE-2021-44228");
  });

  it("keeps the own news when a newer report was opened from a file", () => {
    const own = run("a");
    expect(lastNews([run("b", { imported: true }), own])).toBe(own);
  });

  it("names the connection when the engine never started", () => {
    expect(endedText(run("a", { state: "failed", phase: "queued", outcome: "backend_error", final_available: false })).text).toContain("internet connection");
  });

  it("opens a link whose value has another kind", () => {
    const search = z.object({ q: linkText });
    expect(search.parse({ q: 2021 }).q).toBe("2021");
    expect(search.parse({ q: { a: 1 } }).q).toBeUndefined();
  });

  it("knows which runs are at work, and does not guess without locks", async () => {
    const held = new Set<string>();
    vi.stubGlobal("navigator", { locks: {
      request: async (name: string, work: () => Promise<void> | undefined) => { held.add(name); await work(); held.delete(name); },
      query: () => Promise.resolve({ held: [...held].map((name) => ({ name })) }),
    } });
    holdRun("one", () => true);
    expect(await runsInTabs()).toEqual(new Set(["one"]));
    letRunGo("one");
    await Promise.resolve();
    expect(await runsInTabs()).toEqual(new Set());
    vi.stubGlobal("navigator", {});
    expect(await runsInTabs()).toBeNull();
  });

  it("sees that storage is refused instead of failing on it", () => {
    vi.stubGlobal("indexedDB", undefined);
    expect(storageOff()).toBe(true);
  });
});
