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
      <div className="px-4 pt-4 sm:px-5 sm:pt-5">
      <p className="text-sm font-medium text-muted-foreground">{subject}</p>
      <h1 className="mt-1.5 text-xl leading-snug font-semibold text-pretty break-words sm:text-2xl">{brief.headline.split(/((?:CVE|GHSA)-[\w-]+)/).map((part, i) => (i % 2 === 1 ? <span key={part} className="whitespace-nowrap">{part}</span> : part))}</h1>
      </div>
      <div className="panel-body">
      <div className="grid md:grid-cols-3 md:gap-x-6">
        {PARTS.map(([key, title]) => brief[key].length > 0 && (
          <section key={key} className="tile" aria-label={title}>
            <h2 className="text-sm font-semibold">{title}</h2>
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
