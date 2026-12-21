import { ExternalLink } from "lucide-react";
import { useState } from "react";

import type { Fact } from "@/lib/sil.summary";

const LONG = 160;

function FactValue({ fact }: { fact: Fact }) {
  const [open, setOpen] = useState(false);
  const long = fact.value.length > LONG;
  return (
    <dd className="min-w-0">
      {fact.badge ? (
        <span className={`inline-flex h-6 items-center rounded-full border px-2.5 text-xs font-semibold ${fact.value === "Active" ? "border-input bg-secondary" : "border-brand bg-brand-soft text-brand"}`}>{fact.value}</span>
      ) : (
        <p className="text-[15px] leading-snug font-medium break-words">{long && !open ? `${fact.value.slice(0, LONG)}…` : fact.value}</p>
      )}
      <p className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
        <a href={fact.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-5 items-center gap-1 underline underline-offset-2 hover:text-foreground">
          {fact.source}
          <ExternalLink className="size-3" aria-hidden="true" />
          <span className="sr-only"> (opens in a new window)</span>
        </a>
        {fact.differs && <span className="font-medium text-foreground">≠ Sources differ</span>}
        {long && (
          <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="cursor-pointer font-medium underline underline-offset-2 hover:text-foreground">
            {open ? "Show less" : "Show all"}
          </button>
        )}
      </p>
    </dd>
  );
}

/** The facts first: what the sources say now, each with the source it comes from. */
export function KeyFacts({ facts }: { facts: readonly Fact[] }) {
  if (facts.length === 0) return null;
  return (
    <dl className="mt-4 grid gap-x-6 rounded-2xl border bg-card px-3.5 sm:grid-cols-2 sm:px-4">
      {facts.map((fact) => (
        <div key={fact.key} className={`border-b py-2.5 last:border-b-0 ${fact.key === "action" ? "sm:col-span-2" : ""}`}>
          <dt className="text-xs text-muted-foreground">{fact.label}</dt>
          <FactValue fact={fact} />
        </div>
      ))}
    </dl>
  );
}
