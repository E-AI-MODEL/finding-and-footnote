import { useEffect, useState } from "react";

import { elapsed } from "@/lib/sil.format";
import type { RunStatus } from "@/lib/sil.schema";

/** How long the check runs, and how much time it may still use. */
export function LiveTime({ run }: { run: RunStatus }) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => {
    setNow(Date.now());
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);
  const limit = run.live?.seconds_limit ?? 0;
  if (now === null || !run.started_at || limit <= 0) return null;
  const used = Math.max(0, (now - new Date(run.started_at).getTime()) / 1000);
  return (
    <div className="mt-4">
      <div className="h-1.5 overflow-hidden rounded-full bg-accent" aria-hidden="true">
        <div className="h-full rounded-full bg-primary transition-[width] duration-1000 ease-linear" style={{ width: `${Math.min(100, (used / limit) * 100)}%` }} />
      </div>
      <p className="mt-1.5 text-sm text-muted-foreground">
        <span className="font-mono tabular-nums">{elapsed(used)}</span> {used >= limit ? "Almost done: writing the report." : `of at most ${elapsed(limit)}, often less.`}
      </p>
    </div>
  );
}

/** What a running check can already tell. A preview: the result at the end is checked again. */
export function LiveFound({ run }: { run: RunStatus }) {
  const live = run.live;
  if (!live || live.found.length === 0) return <p className="py-2 text-sm text-muted-foreground">Nothing that stands out yet.</p>;
  return (
    <div className="py-2">
      <ul className="space-y-1.5 text-sm leading-relaxed">
        {live.found.map((line) => <li key={line} className="border-l-2 border-primary/40 pl-2.5 break-words">{line}</li>)}
      </ul>
      {live.found_total > live.found.length && <p className="mt-1 text-xs text-muted-foreground">{live.found_total - live.found.length} more are in the result at the end.</p>}
      <p className="mt-1 text-xs text-muted-foreground">A preview, not yet checked. The result at the end can differ.</p>
    </div>
  );
}
