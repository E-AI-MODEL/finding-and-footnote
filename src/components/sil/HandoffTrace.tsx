import { Disclosure } from "@/components/sil/Disclosure";
import { pdfPage, TRACED } from "@/data/dossier";

const day = (value: string) => new Date(`${value}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });

/** One documented case drawn as it happened: the same date at three places, and where the change stopped. */
export function HandoffTrace({ compact = false }: { compact?: boolean }) {
  return (
    <figure aria-labelledby="handoff-caption">
      <ol className="handoff">
        {TRACED.stages.map((stage) => (
          <li key={stage.name} data-late={stage.value === TRACED.before}>
            <p className="text-[13px] text-muted-foreground">{stage.role}</p>
            <p className="font-semibold">{stage.name}</p>
            <p className="handoff-date">
              {stage.value === TRACED.before && <span className="mr-2 text-sm font-medium text-muted-foreground">Still showed</span>}
              {stage.was && <del className="mr-2 text-base font-normal text-muted-foreground"><span className="sr-only">was </span>{day(stage.was)}</del>}
              <span className="whitespace-nowrap">{day(stage.value)}</span>
            </p>
            <p className="text-sm leading-relaxed">{stage.told}</p>
            {!compact && <p className="mt-1.5 flex flex-wrap gap-x-3 text-xs">
              {stage.links.map(([id, url]) => <a key={id} href={url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-8 items-center font-mono underline underline-offset-4">{id}</a>)}
            </p>}
          </li>
        ))}
      </ol>
      <figcaption id="handoff-caption" className="mt-4 max-w-2xl border-t pt-3 text-sm leading-relaxed text-muted-foreground">
        {compact ? <Disclosure label="View the sources and limits" className="sil-home-disclosure">
          <p className="mb-2">The due date of {TRACED.record}. {TRACED.limit}</p>
          <ul className="mb-2 space-y-1">
            {TRACED.stages.map((stage) => <li key={stage.name}>
              {stage.name}:{" "}{stage.links.map(([id, url]) => <a key={id} href={url} target="_blank" rel="noopener noreferrer" className="mr-3 inline-flex min-h-9 items-center underline underline-offset-4">{id}</a>)}
            </li>)}
          </ul>
          <a href={pdfPage(6)} target="_blank" rel="noopener noreferrer" className="underline underline-offset-4">{TRACED.id} in the dossier</a>
        </Disclosure> : <>
          The due date of {TRACED.record}. {TRACED.limit}{" "}
          <a href={pdfPage(6)} target="_blank" rel="noopener noreferrer" className="font-medium text-foreground underline underline-offset-4">{TRACED.id} in the dossier</a>
        </>}
      </figcaption>
    </figure>
  );
}
