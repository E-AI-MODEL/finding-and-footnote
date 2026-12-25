import { Link } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";

import { brief } from "@/lib/sil.brief";
import { formatMoment } from "@/lib/sil.format";
import { outcomeRows } from "@/lib/sil.outcome";
import type { Finding } from "@/lib/sil.schema";
import { Panel } from "./PageHero";

/** What the last run found, in four lines that always stand there, also when the answer is "nothing". */
export function Outcome({ finding, id }: { finding: Finding; id: string }) {
  return (
    <Panel id="outcome" title="What came out" aside={formatMoment(finding.observed_at) ?? undefined}>
      {!finding.fixes?.length && <p className="text-lg leading-snug font-semibold break-words">{brief(finding).headline}</p>}
      <dl className="mt-3">
        {outcomeRows(finding).map((row) => (
          <div key={row.label} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3 border-t py-2.5 text-[15px] leading-snug">
            <dt className="font-semibold">{row.label}</dt>
            <dd className={`break-words ${row.found ? "" : "text-muted-foreground"}`}>{row.text}</dd>
          </div>
        ))}
      </dl>
      <Link to="/result/$id" params={{ id }} className="mt-2 inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-input px-4 text-sm font-medium hover:bg-accent">See the whole result <ArrowRight className="size-4" aria-hidden="true" /></Link>
    </Panel>
  );
}
