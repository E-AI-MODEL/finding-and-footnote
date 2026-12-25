const STEPS = ["low", "medium", "high", "critical"] as const;

/** How severe, at a glance: the four levels of CVSS, the worldwide scale, as the record rates it. The word always stands next to the colour. */
export function SeverityScale({ rating, className = "" }: { rating: string | null; className?: string }) {
  const [, word, score] = /^(\w+)(?: \((\d+(?:\.\d)?)\))?$/.exec(rating ?? "") ?? [];
  const at = STEPS.findIndex((s) => s === word?.toLowerCase());
  const said = at < 0 ? "No severity rating yet" : `${word}${score ? `, ${score} out of 10` : ""}`;
  return (
    <div className={`sil-scale ${className}`} data-level={at < 0 ? undefined : STEPS[at]}>
      <span className="sil-scale-bar" aria-hidden="true">{STEPS.map((s, i) => <i key={s} data-on={i <= at || undefined} />)}</span>
      <span className="sil-scale-word"><span className="sr-only">Severity: </span>{said}</span>
    </div>
  );
}
