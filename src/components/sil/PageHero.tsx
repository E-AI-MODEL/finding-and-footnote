import type { ReactNode } from "react";

/** The top of a workspace: its name and, in one or two lines, what it is for. */
export function PageHero({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="page-hero">
      <h1 className="page-title">{title}</h1>
      {children && <div className="mt-1.5 max-w-2xl text-[15px] leading-relaxed text-pretty text-muted-foreground">{children}</div>}
    </header>
  );
}

/** One framed part of a page, with its name in the strip on top. */
export function Panel({ id, title, aside, children, className = "" }: { id: string; title: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section aria-labelledby={id} className={`panel ${className}`}>
      <div className="panel-head">
        <h2 id={id} className="text-base font-semibold">{title}</h2>
        {aside && <div className="text-xs text-muted-foreground">{aside}</div>}
      </div>
      <div className="panel-body">{children}</div>
    </section>
  );
}
