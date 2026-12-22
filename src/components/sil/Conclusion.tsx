import { ChevronRight } from "lucide-react";

import { COVERAGE } from "@/lib/sil.report";
import type { Coverage } from "@/lib/sil.schema";
import type { TimelineEntry } from "@/lib/sil.summary";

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
            <a href={entry.url} target="_blank" rel="noopener noreferrer" className="rounded-lg border bg-card px-2.5 py-1 hover:bg-accent">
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
