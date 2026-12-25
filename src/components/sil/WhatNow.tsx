import type { ReactNode } from "react";
import { ArrowRight, type LucideIcon } from "lucide-react";

export type Choice = { title: string; hint: string; icon?: LucideIcon; run: () => void };

/** The end of every function: the next step first, then each way to take the result along with what it is good for. */
export function WhatNow({ children, choices, note }: { children?: ReactNode; choices: Choice[]; note: string }) {
  return (
    <section aria-labelledby="what-now" className="panel mt-6">
      <div className="panel-head"><h2 id="what-now" className="text-base font-semibold">What now?</h2></div>
      <div className="panel-body">
        {children && <div className="mb-4 empty:hidden">{children}</div>}
        <h3 className="text-sm font-semibold">Take this result along</h3>
        <ul className="sil-case-reader sil-take-along mt-2">
          {choices.map((c) => (
            <li key={c.title}>
              <button type="button" onClick={c.run} className="press sil-take-choice">
                {c.icon && <c.icon className="sil-take-icon" strokeWidth={1.25} aria-hidden="true" />}
                <span className="min-w-0 flex-1"><span className="block text-[15px] font-medium">{c.title}</span><span className="block text-sm leading-snug text-muted-foreground">{c.hint}</span></span>
                <ArrowRight className="sil-take-arrow" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs leading-relaxed text-muted-foreground">{note}</p>
      </div>
    </section>
  );
}
