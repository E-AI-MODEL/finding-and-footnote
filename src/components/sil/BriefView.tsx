import { ALWAYS, type Brief } from "@/lib/sil.brief";

const PARTS = [
  ["found", "What was found"],
  ["uncertain", "What is uncertain"],
  ["next", "What you can do"],
] as const;

/** The first screen of a result: the answer in one line and three short lists. Everything below it is the evidence. */
export function BriefView({ brief, subject, state }: { brief: Brief; subject: string; state: string }) {
  return (
    <div>
      <p className="text-sm text-muted-foreground">{subject}</p>
      <h1 className="mt-1.5 text-2xl leading-tight font-light tracking-tight text-pretty break-words sm:text-4xl">{brief.headline.split(/((?:CVE|GHSA)-[\w-]+)/).map((part, i) => (i % 2 === 1 ? <span key={part} className="whitespace-nowrap">{part}</span> : part))}</h1>
      <div className="mt-5 grid border-t border-foreground md:grid-cols-3 md:gap-8">
        {PARTS.map(([key, title]) => brief[key].length > 0 && (
          <section key={key} className="border-b py-3.5 md:border-b-0" aria-label={title}>
            <h2 className="text-sm font-medium">{title}</h2>
            <ul className="mt-1.5 space-y-2 text-[15px] leading-normal">
              {brief[key].map((line) => <li key={line} className="break-words">{line}</li>)}
            </ul>
          </section>
        ))}
      </div>
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{ALWAYS} {state}</p>
    </div>
  );
}
