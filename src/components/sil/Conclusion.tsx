import { ChevronRight, Info, RotateCw, TriangleAlert } from "lucide-react";

import { ANSWER, COVERAGE, RELATION } from "@/lib/sil.report";
import type { Conclusion, Coverage } from "@/lib/sil.schema";
import type { TimelineEntry } from "@/lib/sil.summary";

/** The answer in one sentence, with what limits it directly beneath, and outcome and source relation side by side. */
export function Verdict({ conclusion, title, interim }: { conclusion: Conclusion; title: string; interim: boolean }) {
  return (
    <div className="research-verdict rounded-2xl border p-4 sm:p-5">
      <p className="text-sm font-medium text-brand">
        {title}
        {interim && " · interim result"}
      </p>
      <h1 className="mt-1 text-xl leading-snug font-semibold tracking-tight text-pretty sm:text-2xl">{conclusion.sentence}</h1>
      {conclusion.limit && (
        <p className="mt-2.5 grid grid-cols-[auto_minmax(0,1fr)] gap-2 text-sm leading-relaxed">
          <Info className="mt-0.5 size-4 text-brand" aria-hidden="true" />
          <span>
            <span className="font-semibold">Note: </span>
            {conclusion.limit}
          </span>
        </p>
      )}
      <dl className="mt-3 grid grid-cols-2 gap-2 text-sm">
        <div className="rounded-xl bg-secondary px-3 py-2">
          <dt className="text-xs text-muted-foreground">Outcome</dt>
          <dd className="mt-0.5 font-medium">{ANSWER[conclusion.outcome]}</dd>
        </div>
        <div className="rounded-xl bg-secondary px-3 py-2">
          <dt className="text-xs text-muted-foreground">Source relation</dt>
          <dd className="mt-0.5 font-medium">{RELATION[conclusion.relation]}</dd>
        </div>
      </dl>
    </div>
  );
}

/** Sources that did not fully answer, each with the reason, and one button to run the check again. */
export function Warnings({ items, onRetry, busy }: { items: readonly { source: string; reason: string }[]; onRetry: (() => void) | null; busy: boolean }) {
  if (items.length === 0) return null;
  return (
    <section aria-label="Warnings" className="mt-4 rounded-2xl border border-brand/40 bg-card p-3.5">
      <p className="flex items-center gap-2 text-sm font-semibold">
        <TriangleAlert className="size-4 text-brand" aria-hidden="true" />
        Completed with warnings: {items.length === 1 ? "one source was not fully checked" : `${items.length} sources were not fully checked`}
      </p>
      <ul className="mt-2 space-y-1 text-[13px] leading-relaxed">
        {items.map((item) => (
          <li key={item.source}>
            <span className="font-medium">{item.source}</span>
            <span className="text-muted-foreground">: {item.reason}</span>
          </li>
        ))}
      </ul>
      {onRetry && (
        <button
          type="button"
          disabled={busy}
          onClick={onRetry}
          className="press mt-3 inline-flex h-9 cursor-pointer items-center gap-2 rounded-full border border-input bg-background px-3.5 text-[13px] font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60"
        >
          <RotateCw className={`size-3.5 ${busy ? "animate-spin" : ""}`} aria-hidden="true" />
          {items.length === 1 ? `Retry ${items[0]?.source ?? "source"}` : "Retry failed sources"}
        </button>
      )}
    </section>
  );
}

/** When each source first published, in order of time. Order only: it is not a propagation path. */
export function Timeline({ entries }: { entries: readonly TimelineEntry[] }) {
  if (entries.length < 2) return null;
  return (
    <div>
      <h3 className="text-sm font-semibold">Publication timeline</h3>
      <p className="mt-0.5 text-xs text-muted-foreground">Order in time, from the sources' own timestamps. It does not show which source took the record from which.</p>
      <ol className="mt-2 flex flex-wrap items-center gap-x-1 gap-y-1.5 text-[13px]">
        {entries.map((entry, i) => (
          <li key={entry.label} className="inline-flex items-center gap-1">
            {i > 0 && <ChevronRight className="size-3.5 text-muted-foreground" aria-hidden="true" />}
            <a href={entry.url} target="_blank" rel="noopener noreferrer" className="rounded-full border bg-card px-2.5 py-1 hover:bg-accent">
              <span className="font-medium">{entry.label}</span> <span className="font-mono text-xs text-muted-foreground">{entry.shown}</span>
              <span className="sr-only"> (opens in a new window)</span>
            </a>
          </li>
        ))}
      </ol>
    </div>
  );
}

/** What was checked, what was not and why. A finished check has not seen every source. */
export function CoverageList({ coverage, reach }: { coverage: readonly Coverage[]; reach: string }) {
  return (
    <div>
      <h3 className="text-sm font-semibold">Sources checked</h3>
      {reach && <p className="mt-0.5 text-xs text-muted-foreground">{reach}</p>}
      {coverage.length > 0 && (
        <ul className="mt-2 divide-y rounded-2xl border bg-card px-3">
          {coverage.map((entry) => (
            <li key={entry.publisher} className="grid grid-cols-[1.1rem_minmax(0,1fr)] gap-2 py-2 text-[13px]">
              <span aria-hidden="true" className="font-mono">
                {COVERAGE[entry.state].sign}
              </span>
              <span className="min-w-0">
                <span className="font-medium">{entry.publisher}</span>
                <span className="text-muted-foreground">
                  {" "}
                  · {COVERAGE[entry.state].text} · {entry.detail}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
