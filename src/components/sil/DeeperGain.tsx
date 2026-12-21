import { Link } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";

import type { DeeperGain as Gain } from "@/lib/deep-search";

const count = (n: number, one: string, many: string) => (n === 1 ? `1 ${one}` : `${n} ${many}`);

/** What this deeper search added to the result it started from, with the way back. */
export function DeeperGain({ parentId, gain }: { parentId: string; gain: Gain | null }) {
  const lines = gain
    ? [
        gain.differences > 0 ? count(gain.differences, "new difference or change", "new differences or changes") : null,
        gain.comparisons > 0 ? count(gain.comparisons, "new comparison", "new comparisons") : null,
        gain.records.length > 0 ? `${count(gain.records.length, "new record checked", "new records checked")}: ${gain.records.join(", ")}` : null,
        gain.evidence > 0 ? count(gain.evidence, "new evidence item", "new evidence items") : null,
      ].filter((line) => line !== null)
    : [];
  return (
    <section aria-label="Deep search result" className="mb-5 rounded-2xl border bg-card p-4">
      {gain && (
        <div className="mb-3">
          <p className="font-semibold">{lines.length > 0 ? "What the deep search added" : "The deep search found nothing new"}</p>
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
            <p className="mt-1 text-[15px] leading-relaxed text-muted-foreground">This result holds nothing that was not in the previous result.</p>
          )}
        </div>
      )}
      <Link
        to="/result/$id"
        params={{ id: parentId }}
        className="press inline-flex h-9 items-center gap-1.5 rounded-full border border-input bg-background px-3.5 text-[13px] font-medium hover:bg-accent"
      >
        <ArrowLeft className="size-3.5" aria-hidden="true" />
        Previous result
      </Link>
    </section>
  );
}
