import type { Verdict } from "./sil.format";
import type { BackendProblem, Comparison, Finding, RunStatus } from "./sil.schema";

export const VERDICT: Record<Verdict, { text: string; sign: string }> = {
  different: { text: "The sources do not agree", sign: "≠" },
  changed: { text: "The record was changed", sign: "Δ" },
  equal: { text: "No difference found", sign: "=" },
  side_by_side: { text: "Shown side by side", sign: "≈" },
  none: { text: "Nothing to compare", sign: "–" },
};

export const RESULT: Record<Comparison["result"], { text: string; sign: string }> = {
  changed: { text: "Changed", sign: "Δ" },
  different: { text: "Different", sign: "≠" },
  equal: { text: "Equal", sign: "=" },
  earlier_value_shown: { text: "Still shows the old value", sign: "≠" },
  new_value_shown: { text: "Shows the new value", sign: "=" },
  both_values_shown: { text: "Shows both values", sign: "±" },
  value_not_found: { text: "Value not found", sign: "?" },
  not_directly_comparable: { text: "Not directly comparable", sign: "≈" },
};

/** Two words for one severity level, such as medium and moderate. */
export const TERMINOLOGY = { text: "Terminology difference (same level)", sign: "≈" };

type Outcome = NonNullable<RunStatus["outcome"]> | "in_progress";

export const OUTCOME: Record<Outcome, { title: string; text: string }> = {
  in_progress: { title: "In progress", text: "The check is still running. This is what is ready so far." },
  completed: { title: "Completed", text: "" },
  partial: { title: "Completed with warnings", text: "Not every source could be checked. You see what did succeed." },
  no_sources: { title: "Nothing found", text: "No sources were found for this query. That does not mean nothing is wrong." },
  no_difference: { title: "Completed", text: "No difference found. This holds only for what was checked." },
  insufficient_evidence: { title: "Not enough found", text: "There was too little to compare the sources fairly." },
  source_unavailable: { title: "Sources unreachable", text: "The sources did not give an answer that can be read. Try again later." },
  rate_limited: { title: "Rate limited", text: "The sources are rate limiting requests. Try again in an hour." },
  timeout: { title: "Completed with warnings", text: "The time limit was reached. You see what was found until then." },
  cancelled: { title: "Stopped", text: "You stopped the check. You see what was found until then." },
  backend_error: { title: "Failed", text: "Something went wrong on our side. Run the query again." },
};

/** A run that was cut off is not a fault of the check: the page went away, or it took too long. */
const CUT_OFF = { title: "Interrupted", text: "This check stopped halfway, because the page was closed, reloaded or put away by the browser. A phone can do that when another app is in front. Run it again and keep this page open." };
/** The engine never started, so nothing was asked of any source. */
const NOT_STARTED = { title: "Could not start", text: "The research engine could not be loaded. Check your internet connection and try again." };
const TOO_LONG = { title: "Time limit reached", text: "The check took too long and stopped before there was a result. Run it again, or ask about one source or one field." };

/** What a finished run says about itself. Without a result, a text may not point to one. */
export function endedText(run: Pick<RunStatus, "state" | "outcome" | "partial_available" | "final_available"> & { phase?: RunStatus["phase"] }): { title: string; text: string } {
  if (run.state === "interrupted" && run.outcome === "backend_error") return CUT_OFF;
  if (run.state === "failed" && run.phase === "queued") return NOT_STARTED;
  if (run.outcome === "timeout" && !run.partial_available && !run.final_available) return TOO_LONG;
  return OUTCOME[run.outcome ?? "cancelled"];
}

export type Pill = { text: string; tone: "ok" | "warn" | "busy" | "muted" };

/** The one status a run or result shows. A running check is never also called completed. */
export function statusPill(outcome: Outcome | null, active: boolean, news = false): Pill {
  // News stands on the records themselves, so "Not enough found" next to it would contradict it.
  if (!active && news && (outcome === "insufficient_evidence" || outcome === "no_sources")) return { text: "Completed", tone: "ok" };
  if (active || outcome === "in_progress" || outcome === null) return { text: active || outcome === "in_progress" ? "In progress" : "Stopped", tone: active || outcome === "in_progress" ? "busy" : "muted" };
  if (outcome === "completed" || outcome === "no_difference") return { text: "Completed", tone: "ok" };
  if (outcome === "partial" || outcome === "timeout") return { text: "Completed with warnings", tone: "warn" };
  if (outcome === "cancelled") return { text: "Stopped", tone: "muted" };
  return { text: OUTCOME[outcome].title, tone: "warn" };
}

const WHY: Record<string, string> = {
  rate_limited: "rate limited",
  unreachable: "unreachable",
  blocked: "request refused",
  error: "retrieval error",
  budget_exhausted: "time or request limit reached",
};

/** The sources that did not fully answer, each with the reason, taken from what the run recorded. */
export function sourceWarnings(finding: Pick<Finding, "coverage" | "sources">): { source: string; reason: string }[] {
  const fromCoverage = finding.coverage.filter((c) => c.state === "partly" || c.state === "not_examined").map((c) => ({ source: c.publisher, reason: c.detail }));
  if (fromCoverage.length > 0) return fromCoverage;
  return finding.sources
    .filter((s) => s.problems.length > 0)
    .map((s) => ({ source: s.publisher, reason: s.problems.map((p) => `${p.count} × ${WHY[p.status] ?? p.status}`).join(", ") }));
}

export const PROBLEM: Record<BackendProblem, string> = {
  backend_unavailable: "The search could not start. Check your internet connection and try again.",
  busy: "A check is already running. Wait until it is done or stop it first.",
  rejected: "No product name or CVE number could be read here. Use Latin letters and 2 to 600 characters.",
  not_found: "This result no longer exists.",
  invalid_response: "The response arrived damaged and is not shown. Try again.",
};

export const STEPS = [
  ["preparing", "Preparing"],
  ["searching", "Searching sources"],
  ["fetching", "Fetching records"],
  ["comparing", "Comparing"],
  ["checking", "Verifying"],
] as const;

export function isActive(run: RunStatus): boolean {
  return run.state === "queued" || run.state === "running";
}

/** What one line of a run list says about a run, in words. */
export function runStateText(run: RunStatus): string {
  if (run.state === "queued") return "Queued";
  if (run.state === "running") return run.cancel_requested ? "Stopping" : (STEPS.find(([key]) => key === run.phase)?.[1] ?? "In progress");
  return endedText(run).title;
}

export function runTitle(scope: Pick<RunStatus["scope"], "identifiers" | "keywords"> & {mode?: string}): string {
  if (scope.identifiers.length > 0) return scope.identifiers.join(", ");
  if (scope.keywords.length > 0) return scope.keywords.join(" ");
  return scope.mode === "nuggets" ? "Nuggets" : scope.mode === "inquiry" ? "Agent Discovery" : "Recent changes";
}
