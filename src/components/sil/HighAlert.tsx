import { highAlerts, nuggetName, otherNuggets } from "@/lib/sil.alert";
import { NuggetBody } from "./NuggetBody";
import type { Finding } from "@/lib/sil.schema";

/** Text that can do harm, recognised by its form. It is shown early, but only news that a second source confirms is a high alert (NewsView). */
export function HighAlert({ finding, className = "" }: { finding: Finding; className?: string }) {
  const alerts = highAlerts(finding);
  const others = otherNuggets(finding).length;
  if (alerts.length === 0) return null;
  return (
    <section role="alert" aria-label="To check" className={`border-y border-border bg-background ${className}`}>
      <p className="py-3 text-base font-semibold">To check, not confirmed yet{alerts.length > 1 && ` (${alerts.length})`}</p>
      <ul className="divide-y divide-border">
        {alerts.map((n) => (
          <li key={n.question} className="py-3">
            <p className="leading-snug font-semibold">{nuggetName(n)}</p>
            <div className="mt-2"><NuggetBody nugget={n} /></div>
            <p className="mt-3 text-[15px] leading-relaxed"><span className="font-semibold">Next step: </span>{n.next}</p>
          </li>
        ))}
      </ul>
      <p className="border-t py-2.5 text-xs text-muted-foreground sm:px-5">{others > 0 ? `${others} other ${others === 1 ? "find stands" : "finds stand"} under Unusual text, with the passage and the status.` : "No other unusual text in this run."}</p>
    </section>
  );
}
