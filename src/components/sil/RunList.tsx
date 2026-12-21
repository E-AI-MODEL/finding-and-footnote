import { Link } from "@tanstack/react-router";
import { AlertCircle, ChevronRight, CircleCheck, CircleSlash, Clock, Heart, LoaderCircle } from "lucide-react";

import { formatLocal } from "@/lib/sil.format";
import { isActive, runStateText, runTitle } from "@/lib/sil.labels";
import type { RunStatus } from "@/lib/sil.schema";

function StateIcon({ run }: { run: RunStatus }) {
  const cls = "size-4 shrink-0";
  if (run.state === "queued") return <Clock className={cls} aria-hidden="true" />;
  if (run.state === "running") return <LoaderCircle className={`${cls} animate-spin`} aria-hidden="true" />;
  if (run.outcome === "completed" || run.outcome === "no_difference" || run.outcome === "partial" || run.outcome === "timeout") return <CircleCheck className={cls} aria-hidden="true" />;
  if (run.outcome === "cancelled") return <CircleSlash className={cls} aria-hidden="true" />;
  return <AlertCircle className={`${cls} text-brand`} aria-hidden="true" />;
}

export function RunRow({ run, saved = false }: { run: RunStatus; saved?: boolean }) {
  const hasResult = run.final_available || run.partial_available;
  return (
    <li className="tilt-row">
      <Link
        to="/result/$id"
        params={{ id: run.id }}
        className="press grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-2xl border bg-card p-4 hover:border-input hover:bg-accent/40"
      >
        <span className="min-w-0">
          <span className={`block truncate font-medium ${run.scope.identifiers.length > 0 ? "font-mono text-[15px]" : ""}`}>{runTitle(run.scope)}</span>
          {run.scope.focus.length > 0 && <span className="mt-0.5 block truncate text-sm text-muted-foreground">{run.scope.focus.join(", ")}</span>}
          <span className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <StateIcon run={run} />
              {runStateText(run)}
            </span>
            {saved && (
              <span className="inline-flex items-center gap-1 font-medium">
                <Heart className="size-3.5 fill-current text-brand" aria-hidden="true" />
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
