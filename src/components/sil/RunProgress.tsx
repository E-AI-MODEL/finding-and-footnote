import { STEPS } from "@/lib/sil.labels";
import { scopeParts } from "@/lib/sil.report";
import type { RunStatus } from "@/lib/sil.schema";
import { HoldButton } from "./controls";
import { Disclosure } from "./Disclosure";
import { LiveFound, LiveTime } from "./LiveRun";
import { ResearchRounds } from "./ResearchRounds";
import { Working } from "./Working";

/** A running check, the same on every page: that it runs, what it does now, how long it may take. The rest is folded. */
export function RunProgress({ run, stopping, onStop }: { run: RunStatus; stopping: boolean; onStop: () => void }) {
  const phase = STEPS.find(([key]) => key === run.phase)?.[1] ?? "In progress";
  const stats: [string, number][] = [
    ["Requests", run.progress.requests],
    ["Records", run.progress.records],
    ["Comparisons", run.progress.comparisons],
  ];
  return (
    <Working title={run.state === "queued" ? "Getting ready" : phase} now={run.live?.now ?? "Loading the research engine. The first time takes a little longer."}>
      <LiveTime run={run} />
      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm leading-relaxed">Keep this tab open. You can look at other pages here.</p>
        <HoldButton label="Hold to stop" busyLabel="Stopping…" busy={stopping || run.cancel_requested} onConfirm={onStop} />
      </div>
      <div className="mt-3 border-t">
        <Disclosure label={`Found so far (${run.live?.found_total ?? 0})`} className="plain text-sm"><LiveFound run={run} /></Disclosure>
        <Disclosure label="Details of this check" className="plain border-t text-sm">
          <p className="pt-2 leading-relaxed"><span className="text-muted-foreground">Query: </span>{scopeParts(run.scope).join(" · ")}</p>
          <ResearchRounds round={run.progress.round} />
          <dl className="mt-3 mb-2 grid grid-cols-3 gap-2">
            {stats.map(([name, value]) => (
              <div key={name} className="rounded-lg bg-secondary px-3 py-2">
                <dd className="font-mono text-base font-medium tabular-nums">{value}</dd>
                <dt className="text-xs text-muted-foreground">{name}</dt>
              </div>
            ))}
          </dl>
        </Disclosure>
      </div>
    </Working>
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
