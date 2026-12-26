import { Link } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";

import { brief } from "@/lib/sil.brief";
import { discoveryCard } from "@/lib/sil.cards";
import { formatMoment } from "@/lib/sil.format";
import { outcomeRows } from "@/lib/sil.outcome";
import type { Finding } from "@/lib/sil.schema";
import { Panel } from "./PageHero";
import { TakeCard } from "./TakeCard";

/** What the last run found, in four lines that always stand there, also when the answer is "nothing". */
export function Outcome({ finding, id }: { finding: Finding; id: string }) {
  const { headline } = brief(finding);
  const rows = outcomeRows(finding);
  return (
    <Panel id="outcome" title="What came out" aside={formatMoment(finding.observed_at) ?? undefined}>
      {!finding.fixes?.length && <p className="text-lg leading-snug font-semibold break-words">{headline}</p>}
      <dl className="mt-3">
        {rows.map((row) => (
          <div key={row.label} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3 border-t py-2.5 text-[15px] leading-snug">
            <dt className="font-semibold">{row.label}</dt>
            <dd className={`break-words ${row.found ? "" : "text-muted-foreground"}`}>{row.text}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-x-4">
      <Link to="/result/$id" params={{ id }} className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-input px-4 text-sm font-medium hover:bg-accent">See the whole result <ArrowRight className="size-4" aria-hidden="true" /></Link>
      <TakeCard card={() => discoveryCard(finding, headline, rows)} name={headline} className="ml-auto" />
      </div>
    </Panel>
  );
}
