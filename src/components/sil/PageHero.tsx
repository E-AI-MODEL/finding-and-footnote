import type { ReactNode } from "react";

const wave = (y: number) => `M0,${y} Q300,${y - 22} 600,${y} T1200,${y}`;

/** The band at the top of a workspace: the title on its own layer. The panels below it lie over its lower edge. */
export function PageHero({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="page-hero">
      <svg className="page-hero-lines" viewBox="0 0 1200 240" preserveAspectRatio="none" aria-hidden="true">
        {[60, 100, 140, 180, 220].map((y) => <path key={y} d={wave(y)} />)}
      </svg>
      <div className="mx-auto max-w-4xl px-4 pt-9 pb-20 sm:px-5 sm:pt-12">
        <h1 className="page-title">{title}</h1>
        {children && <div className="mt-3 max-w-2xl text-base leading-relaxed text-pretty">{children}</div>}
      </div>
    </header>
  );
}

/** One framed part of a page, with its name in the strip on top. */
export function Panel({ id, title, aside, children, className = "" }: { id: string; title: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section aria-labelledby={id} className={`panel ${className}`}>
      <div className="panel-head">
        <h2 id={id} className="text-[15px] font-semibold">{title}</h2>
        {aside && <div className="text-xs text-muted-foreground">{aside}</div>}
      </div>
      <div className="panel-body">{children}</div>
    </section>
  );
}
