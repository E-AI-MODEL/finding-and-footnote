import { highAlerts, isBareAddress, nuggetName, type Nugget } from "@/lib/sil.alert";
import type { Finding } from "@/lib/sil.schema";
import { NuggetBody } from "./NuggetBody";

/** Text without a proven meaning, one line per source, so raw data never fills the page. Every passage stays one tap away. */
export function Unusual({ finding }: { finding: Finding }) {
  if (!finding.nuggets) return null;
  const alerts = new Set(highAlerts(finding));
  const groups = new Map<string, Nugget[]>();
  for (const n of finding.nuggets.filter((x) => !alerts.has(x))) {
    const where = isBareAddress(n) ? "E-mail addresses in data fields" : (n.places[0]?.publisher ?? "A source");
    groups.set(where, [...(groups.get(where) ?? []), n]);
  }
  if (groups.size === 0) return null;
  return (
    <ul className="divide-y rounded-lg border border-input/70">
      {[...groups].map(([where, rows]) => (
        <li key={where}>
          <details className="px-4 py-3 text-sm">
            <summary className="min-h-8 cursor-pointer break-words"><span className="font-medium">{where}</span> <span className="text-muted-foreground">{[...new Set(rows.map((n) => nuggetName(n)))].join(", ")} ({rows.length})</span></summary>
            <ul className="mt-3 space-y-5">{rows.map((n) => <li key={n.question}><NuggetBody nugget={n} /></li>)}</ul>
          </details>
        </li>
      ))}
    </ul>
  );
}
