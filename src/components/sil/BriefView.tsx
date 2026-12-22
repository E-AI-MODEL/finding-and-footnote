import { ALWAYS, type Brief } from "@/lib/sil.brief";

const PARTS = [
  ["found", "What was found"],
  ["uncertain", "What is uncertain"],
  ["next", "What you can do"],
] as const;

/** The first screen of a result: the answer in one line and three short lists. Everything below it is the evidence. */
export function BriefView({ brief, subject, state }: { brief: Brief; subject: string; state: string }) {
  return (
    <div className="panel">
      <div className="border-b bg-[var(--band)] px-4 py-5 sm:px-6 sm:py-7">
      <p className="text-sm font-medium text-muted-foreground">{subject}</p>
      <h1 className="mt-1.5 text-2xl leading-tight font-medium tracking-tight text-pretty break-words sm:text-3xl">{brief.headline.split(/((?:CVE|GHSA)-[\w-]+)/).map((part, i) => (i % 2 === 1 ? <span key={part} className="whitespace-nowrap">{part}</span> : part))}</h1>
      </div>
      <div className="panel-body">
      <div className="grid gap-3 md:grid-cols-3">
        {PARTS.map(([key, title]) => brief[key].length > 0 && (
          <section key={key} className="tile" aria-label={title}>
            <h2 className="text-sm font-semibold text-brand">{title}</h2>
            <ul className="mt-1.5 space-y-2 text-[15px] leading-normal">
              {brief[key].map((line) => <li key={line} className="break-words">{line}</li>)}
            </ul>
          </section>
        ))}
      </div>
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{ALWAYS} {state}</p>
      </div>
    </div>
  );
}
