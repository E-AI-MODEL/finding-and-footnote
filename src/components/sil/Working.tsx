import { LoaderCircle } from "lucide-react";
import type { ReactNode } from "react";

/** The one thing a page shows first while something runs: that it runs, and what it does now. */
export function Working({ title, now, children }: { title: string; now?: string | undefined; children?: ReactNode }) {
  return (
    <section aria-labelledby="working" className="panel panel-working mt-4">
      <div className="flex items-start gap-3">
        <LoaderCircle className="mt-1 size-5 shrink-0 animate-spin text-brand motion-reduce:animate-none" aria-hidden="true" />
        <div className="min-w-0" role="status">
          <h1 id="working" className="text-xl leading-snug font-semibold">{title}</h1>
          {now && <p className="mt-1 text-[15px] leading-relaxed break-words text-muted-foreground">{now}</p>}
        </div>
      </div>
      {children}
    </section>
  );
}
