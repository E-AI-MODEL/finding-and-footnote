import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { afterAwake } from "@/lib/engine/awake";

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

it("ends a check that is awake too long", () => {
  const done = vi.fn();
  afterAwake(done, 10_000);
  vi.advanceTimersByTime(9_000);
  expect(done).not.toHaveBeenCalled();
  vi.advanceTimersByTime(2_000);
  expect(done).toHaveBeenCalledTimes(1);
});
it("does not count a pause, and can be cancelled", () => {
  const done = vi.fn();
  const cancel = afterAwake(done, 100_000);
  vi.advanceTimersByTime(2_000);
  vi.setSystemTime(Date.now() + 3_600_000);
  vi.advanceTimersByTime(2_000);
  expect(done).not.toHaveBeenCalled();
  cancel();
  vi.advanceTimersByTime(500_000);
  expect(done).not.toHaveBeenCalled();
});
