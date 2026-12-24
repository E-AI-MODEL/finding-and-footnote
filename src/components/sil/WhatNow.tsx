import type { ReactNode } from "react";
import { ArrowRight } from "lucide-react";

export type Choice = { title: string; hint: string; run: () => void };

/** The end of every function: the next step first, then each way to take the result along with what it is good for. */
export function WhatNow({ children, choices, note }: { children?: ReactNode; choices: Choice[]; note: string }) {
  return (
    <section aria-labelledby="what-now" className="panel mt-6">
      <div className="panel-head"><h2 id="what-now" className="text-base font-semibold">What now?</h2></div>
      <div className="panel-body">
        {children && <div className="mb-4 empty:hidden">{children}</div>}
        <h3 className="text-sm font-semibold">Take this result along</h3>
        <ul className="mt-1 divide-y">
          {choices.map((c) => (
            <li key={c.title}>
              <button type="button" onClick={c.run} className="press flex min-h-14 w-full cursor-pointer items-center justify-between gap-3 py-2.5 text-left hover:bg-accent">
                <span className="min-w-0"><span className="block text-[15px] font-medium">{c.title}</span><span className="block text-sm leading-snug text-muted-foreground">{c.hint}</span></span>
                <ArrowRight className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs leading-relaxed text-muted-foreground">{note}</p>
      </div>
    </section>
  );
}
