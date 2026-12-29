// A time limit that counts only while this page is awake. A phone pauses a page when somebody opens another app or locks it; that is no
// time in which the check could do anything. The engine counts the same way (backend/sil_explorer/pipeline.py, Awake).
const TICK_MS = 1000;
// A page in the background may tick once a minute and still works. More than that between two ticks was a pause.
const STEP_MS = 65_000;

/** Calls `done` after `limitMs` awake. Returns what cancels it. */
export function afterAwake(done: () => void, limitMs: number): () => void {
  let used = 0;
  let last = Date.now();
  const timer = window.setInterval(() => {
    const now = Date.now();
    used += Math.min(Math.max(0, now - last), STEP_MS);
    last = now;
    if (used < limitMs) return;
    window.clearInterval(timer);
    done();
  }, TICK_MS);
  return () => window.clearInterval(timer);
}
