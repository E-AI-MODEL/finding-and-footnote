import { useState } from "react";

import { Panel } from "@/components/sil/PageHero";
import { projectFacts, type TraceProject } from "@/lib/sil.trace";

const FIRST = 8;

/** The projects that name a CVE. A color and a word mark a suggestion; which one is followed is up to the reader. */
export function TraceProjects({ projects, follow }: { projects: TraceProject[]; follow: (repo: string) => void }) {
  const [all, setAll] = useState(false);
  const followed = projects.find((p) => p.followed);
  const listed = followed ? [followed, ...projects.filter((p) => p !== followed)] : projects;
  return (
    <Panel id="projects-title" title={followed ? "Follow another project" : "Which project do you want to follow?"} aside={`${projects.length} found`}>
      <p className="mb-3 max-w-2xl text-sm leading-relaxed text-muted-foreground">
        These projects name this vulnerability. The colored ones are a suggestion, because something is visible there: an answer, a merged pull request or a kept security flag. That says nothing about importance. You choose.
      </p>
      <ul className="space-y-2">
        {(all ? listed : listed.slice(0, FIRST)).map((p) => (
          <li key={p.repo} data-suggested={p.suggested || undefined} className="trace-project">
            <div className="min-w-0 flex-1">
              <p className="text-[15px] leading-snug font-medium break-words">{p.repo}{p.suggested && <span className="trace-suggested">Suggested</span>}</p>
              <p className="mt-0.5 text-sm leading-snug break-words">{p.title} <a href={p.url} target="_blank" rel="noopener noreferrer" aria-label={`Open ${p.repo} on GitHub`} className="py-1 font-medium underline underline-offset-4">Open</a></p>
              <p className="mt-0.5 text-[13px] leading-snug text-muted-foreground">{projectFacts(p).join(" · ")}</p>
            </div>
            {p.followed ? <span className="shrink-0 self-center text-sm font-medium">Followed</span> : (
              <button type="button" aria-label={`Follow ${p.repo}`} className="min-h-11 shrink-0 self-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent" onClick={() => follow(p.repo)}>Follow</button>
            )}
          </li>
        ))}
      </ul>
      {!all && listed.length > FIRST && <button type="button" className="mt-3 min-h-11 rounded-lg border px-4 text-sm font-medium" onClick={() => setAll(true)}>Show all {listed.length} projects</button>}
    </Panel>
  );
}
