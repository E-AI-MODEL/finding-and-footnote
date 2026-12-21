import { useEffect, useState } from "react";

import { elapsed } from "@/lib/sil.format";
import { STEPS } from "@/lib/sil.labels";
import { scopeParts } from "@/lib/sil.report";
import type { RunStatus } from "@/lib/sil.schema";
import { HoldButton } from "./controls";

function Elapsed({ since }: { since: string }) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    setNow(Date.now());
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);
  if (now === null) return null;
  return <span className="font-mono tabular-nums">{elapsed((now - new Date(since).getTime()) / 1000)}</span>;
}

/** The steps of a running check. Compact once an interim result is on the page below it. */
export function RunProgress({ run, stopping, onStop, compact = false }: { run: RunStatus; stopping: boolean; onStop: () => void; compact?: boolean }) {
  const index = run.state === "running" ? STEPS.findIndex(([key]) => key === run.phase) : -1;
  const stats: [string, number][] = [
    ["Requests", run.progress.requests],
    ["Records", run.progress.records],
    ["Comparisons", run.progress.comparisons],
  ];
  return (
    <section aria-labelledby="progress" className="rounded-2xl border bg-card p-4 sm:p-5">
      <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">{run.state === "queued" ? "Queued" : `Step ${index + 1} of ${STEPS.length}`}</p>
      <h1 id="progress" className={`mt-0.5 font-semibold tracking-tight ${compact ? "text-base" : "text-xl sm:text-2xl"}`}>
        {run.state === "queued" ? "Starting shortly" : (STEPS[index]?.[1] ?? "In progress")}
      </h1>
      <p className="mt-1.5 text-sm leading-relaxed">
        <span className="text-muted-foreground">Query: </span>
        {scopeParts(run.scope).join(" · ")}
      </p>
      <ol className="mt-3 grid grid-cols-5 gap-1.5" aria-label="Steps">
        {STEPS.map(([key, label], i) => (
          <li key={key} aria-current={i === index ? "step" : undefined}>
            <span className={`relative block h-1.5 overflow-hidden rounded-full ${i < index ? "bg-primary" : "bg-secondary"}`}>
              {i === index && <span aria-hidden="true" className="slide-bar absolute inset-y-0 left-0 w-1/2 rounded-full bg-primary" />}
            </span>
            <span className={`mt-1 hidden text-xs sm:block ${i === index ? "font-semibold" : "text-muted-foreground"}`}>{label}</span>
            <span className="sr-only sm:hidden">
              {label}
              {i < index ? " (done)" : i === index ? " (now)" : ""}
            </span>
          </li>
        ))}
      </ol>
      {!compact && (
        <dl className="mt-4 grid grid-cols-3 gap-2">
          {stats.map(([name, value]) => (
            <div key={name} className="rounded-xl bg-secondary px-3 py-2">
              <dd className="font-mono text-lg font-medium tabular-nums">{value}</dd>
              <dt className="text-xs text-muted-foreground">{name}</dt>
            </div>
          ))}
        </dl>
      )}
      <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <p className="text-[13px] leading-relaxed text-muted-foreground">
          {run.started_at && (
            <>
              Running for <Elapsed since={run.started_at} />. A check takes five minutes at most.{" "}
            </>
          )}
          Keep this tab open: closing it stops the check.
        </p>
        <HoldButton label="Hold to stop" busyLabel="Stopping…" busy={stopping || run.cancel_requested} onConfirm={onStop} />
      </div>
    </section>
  );
}

export function ResultSkeleton() {
  return (
    <div aria-hidden="true" className="mt-6">
      <span className="skeleton h-4 w-44" />
      <span className="skeleton mt-4 h-8 w-full" />
      <span className="skeleton mt-2 h-8 w-3/4" />
      <span className="skeleton mt-6 h-24 w-full rounded-2xl" />
      <span className="skeleton mt-4 h-40 w-full rounded-2xl" />
    </div>
  );
}
