import { Link } from "@tanstack/react-router";
import { ChevronRight, LoaderCircle } from "lucide-react";

import { formatLocal } from "@/lib/sil.format";
import { isActive, runStateText, runTitle } from "@/lib/sil.labels";
import type { RunStatus } from "@/lib/sil.schema";

export function RunRow({ run, saved = false }: { run: RunStatus; saved?: boolean }) {
  const hasResult = run.final_available || run.partial_available;
  return (
    <li className="tilt-row">
      <Link
        to="/result/$id"
        params={{ id: run.id }}
        className="press grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 border-t bg-background px-0 py-3 hover:bg-secondary"
      >
        <span className="min-w-0">
          <span className={`block break-words font-medium ${run.scope.identifiers.length > 0 ? "font-mono text-[15px]" : ""}`}>{runTitle(run.scope)}</span>
          {run.scope.focus.length > 0 && <span className="mt-0.5 block break-words text-sm text-muted-foreground">{run.scope.focus.join(", ")}</span>}
          <span className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
            <span className="inline-flex items-center gap-1.5 font-medium">
              {run.state === "running" && <LoaderCircle className="size-4 shrink-0 animate-spin" aria-hidden="true" />}
              {runStateText(run)}
            </span>
            {run.imported && <span className="rounded-sm border border-input px-1.5 text-xs font-medium">From a file</span>}
            {saved && (
              <span className="rounded-sm border border-primary/30 bg-brand-soft px-1.5 text-xs font-medium text-brand">
                Saved
              </span>
            )}
            <span className="text-muted-foreground">
              {formatLocal(run.created_at)}
              {hasResult && ` · ${run.progress.comparisons} ${run.progress.comparisons === 1 ? "comparison" : "comparisons"}`}
            </span>
          </span>
        </span>
        <ChevronRight className="size-5 shrink-0 text-muted-foreground" aria-hidden="true" />
        <span className="sr-only">{isActive(run) ? "Follow the progress" : "Open this result"}</span>
      </Link>
    </li>
  );
}

export function RunRowSkeleton() {
  return (
    <li className="rounded-2xl border bg-card p-4" aria-hidden="true">
      <span className="skeleton h-5 w-40" />
      <span className="skeleton mt-3 h-4 w-56 max-w-full" />
    </li>
  );
}
