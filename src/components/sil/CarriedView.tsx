import { CARRIED_INTRO, carriedText, outcomeText } from "@/lib/sil.carried";
import { plainQuestion } from "@/lib/sil.plain";
import type { Finding } from "@/lib/sil.schema";
import { Disclosure } from "./Disclosure";
import { Panel } from "./PageHero";

/** What became of the questions an earlier Discovery left open. */
export function CarriedView({ finding }: { finding: Pick<Finding, "carried"> }) {
  const c = finding.carried;
  if (!c) return null;
  return (
    <Panel id="carried" title="Asked again" aside={c.readable ? `${c.asked.length} of ${c.total}` : "Not read"}>
      <p className="text-sm leading-relaxed">{carriedText(c)}</p>
      {c.asked.length > 0 && (
        <Disclosure label={`Questions that were asked again (${c.asked.length})`} className="mt-3 text-sm">
          <p className="mt-1 text-muted-foreground">{CARRIED_INTRO}</p>
          <ul className="mt-3 space-y-4">
            {c.asked.map((row) => (
              <li key={`${row.question}|${row.step}`} className="border-t pt-3">
                <p className="font-medium leading-snug break-words">{plainQuestion(row.question, row.record || null)}</p>
                {row.step && <p className="mt-1 text-muted-foreground">Looked at: {row.step}</p>}
                <p className="mt-1">{outcomeText(row)}.{row.found && <> {row.found} {row.url && <a href={row.url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-4">Open the change<span className="sr-only"> (opens in a new window)</span></a>}</>}</p>
                {plainQuestion(row.question, row.record || null) !== row.question && <p className="mt-1 text-xs break-words text-muted-foreground">Exact question: {row.question}</p>}
              </li>
            ))}
          </ul>
        </Disclosure>
      )}
    </Panel>
  );
}
