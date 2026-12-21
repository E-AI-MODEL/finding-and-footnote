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

export function RunProgress({ run, stopping, onStop }: { run: RunStatus; stopping: boolean; onStop: () => void }) {
  const index = run.state === "running" ? STEPS.findIndex(([key]) => key === run.phase) : -1;
  const stats: [string, number][] = [
    ["Opgevraagd", run.progress.requests],
    ["Gevonden", run.progress.records],
    ["Vergeleken", run.progress.comparisons],
  ];
  return (
    <section aria-labelledby="voortgang" className="rounded-3xl border bg-card p-5 sm:p-7">
      <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
        {run.state === "queued" ? "Even geduld" : `Stap ${index + 1} van ${STEPS.length}`}
      </p>
      <h1 id="voortgang" className="mt-1 font-serif text-2xl font-semibold sm:text-3xl">
        {run.state === "queued" ? "Je bent zo aan de beurt" : (STEPS[index]?.[1] ?? "Bezig")}
      </h1>
      <p className="mt-2 text-sm leading-relaxed">
        <span className="text-muted-foreground">Je zoekt: </span>
        {scopeParts(run.scope).join(" · ")}
      </p>
      <ol className="mt-5 grid grid-cols-5 gap-1.5" aria-label="Stappen">
        {STEPS.map(([key, label], i) => (
          <li key={key} aria-current={i === index ? "step" : undefined}>
            <span className={`relative block h-2 overflow-hidden rounded-full ${i < index ? "bg-primary" : "bg-secondary"}`}>
              {i === index && <span aria-hidden="true" className="slide-bar absolute inset-y-0 left-0 w-1/2 rounded-full bg-primary" />}
            </span>
            <span className={`mt-1.5 hidden text-xs sm:block ${i === index ? "font-semibold" : "text-muted-foreground"}`}>{label}</span>
            <span className="sr-only sm:hidden">
              {label}
              {i < index ? " (gedaan)" : i === index ? " (nu bezig)" : ""}
            </span>
          </li>
        ))}
      </ol>
      <dl className="mt-5 grid grid-cols-3 gap-2">
        {stats.map(([name, value]) => (
          <div key={name} className="rounded-2xl bg-secondary px-3 py-2.5">
            <dd className="font-mono text-xl font-medium tabular-nums">{value}</dd>
            <dt className="text-xs text-muted-foreground">{name}</dt>
          </div>
        ))}
      </dl>
      <div className="mt-5 flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <p className="text-sm leading-relaxed text-muted-foreground">
          {run.started_at && (
            <>
              Bezig sinds <Elapsed since={run.started_at} />. Dit duurt hooguit vijf minuten.{" "}
            </>
          )}
          Laat dit tabblad open: als je het sluit, stopt het zoeken.
        </p>
        <HoldButton label="Houd ingedrukt om te stoppen" busyLabel="Bezig met stoppen…" busy={stopping || run.cancel_requested} onConfirm={onStop} />
      </div>
    </section>
  );
}

export function ResultSkeleton() {
  return (
    <div aria-hidden="true" className="mt-8">
      <span className="skeleton h-4 w-44" />
      <span className="skeleton mt-4 h-8 w-full" />
      <span className="skeleton mt-2 h-8 w-3/4" />
      <span className="skeleton mt-6 h-11 w-full rounded-full" />
      <span className="skeleton mt-6 h-40 w-full rounded-2xl" />
    </div>
  );
}
