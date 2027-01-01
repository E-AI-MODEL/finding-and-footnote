// Messages between the page and the worker that runs the research engine.
export type ToWorker =
  | { kind: "scope"; n: number; question: string }
  | { kind: "run"; id: string; scope: string; created: string; earlier?: { state: string; journal: Uint8Array; only: string } | undefined }
  | { kind: "history"; n: number }
  | { kind: "trace"; n: number; request: string };

export type FromWorker =
  | { kind: "reply"; n: number; ok: true; value: string }
  | { kind: "reply"; n: number; ok: false; reason: "rejected" | "failed" }
  | { kind: "status"; id: string; status: string; finding: string | null }
  | { kind: "carry"; id: string; state: string; journal: Uint8Array }
  | { kind: "ended"; id: string }
  | { kind: "note"; n: number; text: string }
  // The engine could not be loaded. This worker cannot recover from that: a browser remembers a failed import, so the page starts a new one.
  | { kind: "down" };
