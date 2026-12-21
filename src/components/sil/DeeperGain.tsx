import { Link } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";

import type { DeeperGain as Gain } from "@/lib/deep-search";

const count = (n: number, one: string, many: string) => (n === 1 ? `1 ${one}` : `${n} ${many}`);

/** What this deeper search added to the result it started from, with the way back. */
export function DeeperGain({ parentId, gain }: { parentId: string; gain: Gain | null }) {
  const lines = gain
    ? [
        gain.differences > 0 ? count(gain.differences, "nieuw verschil of nieuwe wijziging", "nieuwe verschillen of wijzigingen") : null,
        gain.comparisons > 0 ? count(gain.comparisons, "nieuwe vergelijking", "nieuwe vergelijkingen") : null,
        gain.records.length > 0 ? `${count(gain.records.length, "nieuwe melding bekeken", "nieuwe meldingen bekeken")}: ${gain.records.join(", ")}` : null,
        gain.evidence > 0 ? count(gain.evidence, "nieuw bewijsstuk", "nieuwe bewijsstukken") : null,
      ].filter((line) => line !== null)
    : [];
  return (
    <section aria-label="Verdieping" className="mb-5 rounded-2xl border bg-card p-4">
      {gain && (
        <div className="mb-3">
          <p className="font-semibold">{lines.length > 0 ? "Dit leverde dieper zoeken op" : "Dieper zoeken vond niets nieuws"}</p>
          {lines.length > 0 ? (
            <ul className="mt-1.5 grid gap-1 text-[15px] leading-relaxed">
              {lines.map((line) => (
                <li key={line} className="grid grid-cols-[auto_minmax(0,1fr)] gap-2">
                  <span aria-hidden="true" className="text-brand">
                    +
                  </span>
                  <span className="min-w-0 break-words">{line}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-1 text-[15px] leading-relaxed text-muted-foreground">Dit resultaat bevat niets wat niet al in het vorige resultaat stond.</p>
          )}
        </div>
      )}
      <Link
        to="/onderzoek/$id"
        params={{ id: parentId }}
        className="press inline-flex h-9 items-center gap-1.5 rounded-full border border-input bg-background px-3.5 text-[13px] font-medium hover:bg-accent"
      >
        <ArrowLeft className="size-3.5" aria-hidden="true" />
        Vorige resultaat
      </Link>
    </section>
  );
}
