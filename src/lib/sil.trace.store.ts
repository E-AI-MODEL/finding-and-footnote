// The trace someone is working on. It lives outside the page, so another page can be opened and the trace is still there.
// It is kept in memory only: a log is never written to this device, and a reload or a closed tab ends it.
import { useSyncExternalStore } from "react";

import { runAgentTrace } from "./sil.engine";
import type { AgentTrace, TraceRequest } from "./sil.trace";

type State = { request: TraceRequest | null; note: string | null; trace: AgentTrace | null; problem: string | null };

const EMPTY: State = { request: null, note: null, trace: null, problem: null };
let state = EMPTY;
let latest = 0;
const listeners = new Set<() => void>();

function set(next: Partial<State>) {
  state = { ...state, ...next };
  for (const listener of listeners) listener();
}

/** Starts a trace. A newer one takes its place; an answer that comes late is not shown. */
export async function startTrace(request: TraceRequest): Promise<void> {
  latest += 1;
  const mine = latest;
  set({ request, note: "Loading the research engine", trace: null, problem: null });
  const answer = await runAgentTrace(request, (text) => { if (mine === latest) set({ note: text }); })
    .catch(() => ({ ok: false as const, problem: "The trace could not be made. Try again in a moment." }));
  if (mine !== latest) return;
  set(answer.ok ? { note: null, trace: answer.trace } : { note: null, problem: answer.problem });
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
