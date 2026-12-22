const ROUNDS = ["Initial search", "Follow-up", "Further follow-up"] as const;

/** The native pipeline can stop early; later rounds derive tasks from gaps and reassessment. */
export function ResearchRounds({ round }: { round: number }) {
  return (
    <div className="mt-4">
      <p className="mb-2 text-xs font-medium text-muted-foreground" aria-live="polite">
        {round < 1 ? "Preparing research · up to 3 rounds" : `Research round ${round} of up to 3`}
      </p>
      <ol aria-label="Research rounds" className="grid grid-cols-3 gap-1.5 sm:gap-2">
        {ROUNDS.map((label, index) => {
          const current = round === index + 1;
          const previous = round > index + 1;
          return (
            <li key={label} aria-current={current ? "step" : undefined} className={`min-w-0 rounded-lg border px-2 py-2 text-xs sm:px-3 ${current ? "border-brand bg-brand-soft font-semibold text-brand" : previous ? "bg-secondary text-foreground" : "bg-card text-muted-foreground"}`}>
              <span className="block font-mono text-[11px] tabular-nums">{index + 1}{previous && <span className="sr-only"> (previous)</span>}</span>
              <span className="block leading-snug">{label}</span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
