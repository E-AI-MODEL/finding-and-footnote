import { highAlerts, nuggetName, otherNuggets } from "@/lib/sil.alert";
import { NuggetBody } from "./NuggetBody";
import type { Finding } from "@/lib/sil.schema";

/** Stands above everything else on a page as soon as a run finds it, also while the run is still going. */
export function HighAlert({ finding, className = "" }: { finding: Finding; className?: string }) {
  const alerts = highAlerts(finding);
  const others = otherNuggets(finding).length;
  if (alerts.length === 0) return null;
  return (
    <section role="alert" aria-label="High alert" className={`overflow-clip rounded-lg border-2 border-destructive bg-card shadow-md ${className}`}>
      <p className="bg-destructive px-4 py-2.5 text-lg font-semibold text-destructive-foreground sm:px-5">HIGH ALERT{alerts.length > 1 && ` (${alerts.length})`}</p>
      <ul className="divide-y divide-destructive/30">
        {alerts.map((n) => (
          <li key={n.question} className="px-4 py-4 sm:px-5">
            <p className="text-lg leading-snug font-semibold text-destructive">{nuggetName(n)}</p>
            <div className="mt-2"><NuggetBody nugget={n} /></div>
            <p className="mt-3 text-[15px] leading-relaxed"><span className="font-semibold">Do now: </span>{n.next}</p>
          </li>
        ))}
      </ul>
      <p className="border-t border-destructive/30 px-4 py-2.5 text-xs text-muted-foreground sm:px-5">{others > 0 ? `${others} other ${others === 1 ? "find stands" : "finds stand"} under Golden nuggets, with the passage and the status.` : "There are no other finds."}</p>
    </section>
  );
}
