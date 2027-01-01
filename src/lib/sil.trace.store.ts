// The trace someone is working on. It lives outside the page, so another page can be opened and the trace is still there.
// It is kept in memory only: a log is never written to this device, and a reload or a closed tab ends it.
import { useSyncExternalStore } from "react";

import { runAgentTrace } from "./sil.engine";
import type { AgentTrace, TraceRequest } from "./sil.trace";

/** The item in a result that led here. */
export type From = { run: string; item: string };
type Kept = { request: TraceRequest; trace: AgentTrace };
type State = { request: TraceRequest | null; note: string | null; trace: AgentTrace | null; problem: string | null; before: Kept[]; from: From | null };

const MOST = 10;      // the way back; older traces go
const EMPTY: State = { request: null, note: null, trace: null, problem: null, before: [], from: null };
let state = EMPTY;
let latest = 0;
const listeners = new Set<() => void>();

function set(next: Partial<State>) {
  state = { ...state, ...next };
  for (const listener of listeners) listener();
}

/** Starts a trace. A newer one takes its place, and the one that stood there stays one step back; an answer that comes late is not shown. */
export async function startTrace(request: TraceRequest, from: From | null = state.from): Promise<void> {
  latest += 1;
  const mine = latest;
  const before = state.trace && state.request ? [...state.before, { request: state.request, trace: state.trace }].slice(-MOST) : state.before;
  set({ before, from, request, note: "Loading the research engine", trace: null, problem: null });
  const answer = await runAgentTrace(request, (text) => { if (mine === latest) set({ note: text }); })
    .catch(() => ({ ok: false as const, problem: "The trace could not be made. Try again in a moment." }));
  if (mine !== latest) return;
  set(answer.ok ? { note: null, trace: answer.trace } : { note: null, problem: answer.problem });
}

/** Back to the trace before this one. Nothing is asked again. */
export function previousTrace() {
  const last = state.before.at(-1);
  if (!last) return;
  latest += 1;
  set({ ...last, note: null, problem: null, before: state.before.slice(0, -1) });
}

export function clearTrace() {
  latest += 1;
  set(EMPTY);
}

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};

export const useTrace = (): State => useSyncExternalStore(subscribe, () => state, () => EMPTY);
