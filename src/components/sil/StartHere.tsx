import { Link } from "@tanstack/react-router";

import type { StartPoint } from "@/lib/sil.start";
import { Panel } from "./PageHero";

const button = "press inline-flex min-h-11 items-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent";

function Projects({ cve }: { cve: string }) {
  return <Link to="/agent-trace" search={{ cve }} className={button}>Projects that name {cve}</Link>;
}

/** Where to begin in a result: a colored suggestion with its reason. Nothing opens or runs before the reader chooses. */
export function StartHere({ points, cve, show }: { points: StartPoint[]; cve: string | null; show: (part: "gold" | "differences") => void }) {
  if (points.length === 0 && !cve) return null;
  const linked = new Set<string>();
  return (
    <Panel id="start-here" title={points.length > 0 ? "Where to start" : "Look further"}>
      {points.length > 0 && <p className="mb-3 max-w-2xl text-sm leading-relaxed text-muted-foreground">Suggestions from fixed rules, each with its reason. They say nothing about importance for you. You choose.</p>}
      <ul className="space-y-2">
        {points.map((p) => {
          const { part } = p;
          const fresh = p.cves.filter((id) => !linked.has(id));
          for (const id of fresh) linked.add(id);
          return (
            <li key={p.title} data-suggested className="trace-project flex-col">
              <p className="text-[15px] leading-snug font-medium break-words">{p.title}<span className="trace-suggested">Suggested</span></p>
              <p className="text-sm leading-relaxed break-words">{p.why}</p>
              {p.quote && <p className="text-sm leading-relaxed break-words text-muted-foreground">{p.quote}</p>}
              {p.links.length > 0 && <p className="text-sm leading-relaxed">Read it at {p.links.map((l, i) => <span key={l.name}>{i > 0 && ", "}<a href={l.url} target="_blank" rel="noopener noreferrer" className="py-1 font-medium underline underline-offset-4">{l.name}<span className="sr-only"> (opens in a new window)</span></a></span>)}.</p>}
              {(part || fresh.length > 0) && (
                <div className="flex flex-wrap gap-2">
                  {part && <button type="button" className={button} onClick={() => show(part)}>Show the evidence</button>}
                  {fresh.map((id) => <Projects key={id} cve={id} />)}
                </div>
              )}
            </li>
          );
        })}
      </ul>
      {cve && !linked.has(cve) && <div className={points.length > 0 ? "mt-3" : ""}><Projects cve={cve} /></div>}
    </Panel>
  );
}
