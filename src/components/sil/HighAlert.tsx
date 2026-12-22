import { ALERT_LIMIT, highAlerts, nuggetName } from "@/lib/sil.alert";
import type { Finding } from "@/lib/sil.schema";

/** Stands above everything else on a page as soon as a run finds it, also while the run is still going. */
export function HighAlert({ finding, className = "" }: { finding: Finding; className?: string }) {
  const alerts = highAlerts(finding);
  if (alerts.length === 0) return null;
  return (
    <section role="alert" aria-label="High alert" className={`overflow-clip rounded-lg border-2 border-destructive bg-card shadow-md ${className}`}>
      <p className="bg-destructive px-4 py-2.5 text-lg font-semibold text-destructive-foreground sm:px-5">HIGH ALERT{alerts.length > 1 && ` (${alerts.length})`}</p>
      <ul className="divide-y divide-destructive/30">
        {alerts.map((n) => (
          <li key={n.question} className="px-4 py-4 sm:px-5">
            <p className="text-lg leading-snug font-semibold text-destructive">{nuggetName(n)}</p>
            <p className="mt-1 text-sm">In {n.publisher}, {n.record}</p>
            {n.quote && <p className="mt-3 rounded-lg border border-destructive/40 bg-destructive/5 p-3 font-mono text-[13px] break-all">{n.quote}</p>}
            <p className="mt-3 text-[15px] leading-relaxed"><span className="font-semibold">Do now: </span>{n.next}</p>
            <a href={n.url} target="_blank" rel="noopener noreferrer" className="mt-3 inline-flex min-h-11 items-center rounded-lg border border-destructive px-4 text-sm font-medium text-destructive hover:bg-destructive/5">
              Open the source<span className="sr-only"> (opens in a new window)</span>
            </a>
          </li>
        ))}
      </ul>
      <p className="border-t border-destructive/30 px-4 py-2.5 text-xs text-muted-foreground sm:px-5">{ALERT_LIMIT}</p>
    </section>
  );
}
