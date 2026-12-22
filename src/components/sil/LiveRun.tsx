import { useEffect, useState } from "react";

import { elapsed } from "@/lib/sil.format";
import type { RunStatus } from "@/lib/sil.schema";

const FIRST = 4;

/** What a running check can already tell: the source it reads now, the time it may still use and what it found so far. */
export function LiveRun({ run }: { run: RunStatus }) {
  const [now, setNow] = useState<number | null>(null);
  const [all, setAll] = useState(false);
  useEffect(() => {
    setNow(Date.now());
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);
  const live = run.live;
  if (!live) return null;
  const used = now !== null && run.started_at ? Math.max(0, (now - new Date(run.started_at).getTime()) / 1000) : 0;
  const share = live.seconds_limit > 0 ? Math.min(100, (used / live.seconds_limit) * 100) : 0;
  const shown = all ? live.found : live.found.slice(0, FIRST);
  return (
    <div className="mt-4 space-y-3">
      <div className="tile">
        <p className="text-xs font-medium text-muted-foreground">Now</p>
        <p className="mt-0.5 text-sm leading-relaxed break-words">{live.now}</p>
        {live.seconds_limit > 0 && (
          <>
            <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-accent" aria-hidden="true">
              <div className="h-full rounded-full bg-primary transition-[width] duration-1000 ease-linear" style={{ width: `${share}%` }} />
            </div>
            <p className="mt-1.5 text-xs text-muted-foreground">
              <span className="font-mono tabular-nums">{elapsed(used)}</span> of at most {elapsed(live.seconds_limit)} for reading sources{used >= live.seconds_limit ? "; now finishing the report" : ". It stops earlier when there is nothing left to follow"}.
            </p>
          </>
        )}
      </div>
      <div className="tile">
        <p className="text-sm font-semibold">Found so far <span className="font-mono text-xs font-normal text-muted-foreground">{live.found_total}</span></p>
        {live.found.length === 0 ? <p className="mt-1 text-sm text-muted-foreground">Nothing that stands out yet. The first sources are being read.</p> : (
          <ul className="mt-1.5 space-y-1.5 text-sm leading-relaxed">
            {shown.map((line) => <li key={line} className="border-l-2 border-primary/40 pl-2.5 break-words">{line}</li>)}
          </ul>
        )}
        {live.found.length > FIRST && <button type="button" aria-expanded={all} onClick={() => setAll(!all)} className="mt-1 min-h-11 text-sm font-medium underline underline-offset-4">{all ? "Show fewer" : `Show all ${live.found.length}`}</button>}
        {live.found_total > live.found.length && <p className="text-xs text-muted-foreground">{live.found_total - live.found.length} more are in the result at the end.</p>}
        {live.found.length > 0 && <p className="mt-1 text-xs text-muted-foreground">A preview, not yet checked. The result at the end can differ.</p>}
      </div>
    </div>
  );
}
