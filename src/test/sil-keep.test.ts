import { describe, expect, it } from "vitest";

import { KEEP_MS, KEEP_RUNS, sortKept } from "@/lib/engine/keep";

const now = 1_800_000_000_000;
const idle = () => false;

describe("which results stay on the device", () => {
  it("removes a result after three days", () => {
    const old = { id: "old", created: now - KEEP_MS - 1 };
    const fresh = { id: "fresh", created: now - KEEP_MS + 1000 };
    const { kept, dropped } = sortKept([fresh, old], { saved: new Set(), busy: idle, now });
    expect(kept).toEqual([fresh]);
    expect(dropped).toEqual([old]);
  });

  it("keeps a saved result after three days", () => {
    const old = { id: "old", created: now - 30 * KEEP_MS };
    const { kept, dropped } = sortKept([old], { saved: new Set(["old"]), busy: idle, now });
    expect(kept).toEqual([old]);
    expect(dropped).toEqual([]);
  });

  it("keeps a search in progress", () => {
    const old = { id: "busy", created: now - 2 * KEEP_MS };
    expect(sortKept([old], { saved: new Set(), busy: () => true, now }).kept).toEqual([old]);
  });

  it("keeps the thirty newest, and saved results do not use up that room", () => {
    const plain = Array.from({ length: KEEP_RUNS + 2 }, (_, i) => ({ id: `p${i}`, created: now - i - 10 }));
    const saved = { id: "s", created: now - 1 };
    const { kept, dropped } = sortKept([saved, ...plain], { saved: new Set(["s"]), busy: idle, now });
    expect(kept).toHaveLength(KEEP_RUNS + 1);
    expect(dropped.map((r) => r.id)).toEqual([`p${KEEP_RUNS}`, `p${KEEP_RUNS + 1}`]);
  });

  it("keeps the results that a kept follow-up began from, so the way back works", () => {
    const fresh = { id: "c", created: now - 1, parent_id: "b" }, middle = { id: "b", created: now - 2 * KEEP_MS, parent_id: "a" };
    const first = { id: "a", created: now - 3 * KEEP_MS }, other = { id: "x", created: now - 3 * KEEP_MS };
    const { kept, dropped } = sortKept([fresh, middle, first, other], { saved: new Set(), busy: idle, now });
    expect(kept.map((r) => r.id)).toEqual(["c", "b", "a"]);
    expect(dropped.map((r) => r.id)).toEqual(["x"]);
  });
});
